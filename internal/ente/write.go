package ente

// Writes to museum. Routes and request shapes are museum's at commit
// d7115b1ee4e7a98908d029923ed864e3328ae2b9 (server/cmd/museum/main.go, the
// request structs of server/ente/file.go, collection.go and trash.go), sent
// the way Ente's web app sends them (web/packages/new/photos/services/
// collection.ts and file.ts, web/packages/gallery/services/upload/).
//
// Permanent deletion (/trash/delete, /trash/empty) is deliberately absent:
// the bridge only ever moves files to the trash.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

// ErrConflict means museum refused a magic metadata update because its
// version moved on (museum's ErrVersionMismatch, answered 409): refetch and
// retry.
var ErrConflict = errors.New("ente's copy changed meanwhile")

// MaxBatch is the most files one museum request takes (DefaultMaxBatchSize
// in server/pkg/api/file.go is 1000; Ente's web app batches smaller).
const MaxBatch = 500

// UploadURL is where to PUT one encrypted object (server/ente/file.go
// UploadURL).
type UploadURL struct {
	ObjectKey string `json:"objectKey"`
	URL       string `json:"url"`
}

// UploadURL asks for a presigned upload address for size bytes with this
// base64 MD5 (POST /files/upload-url, UploadURLRequest; the GET
// /files/upload-urls of older clients answers 410). The address must be on
// an allowed storage host.
func (c *Client) UploadURL(ctx context.Context, s Secrets, size int64, md5 string) (UploadURL, error) {
	var res UploadURL
	body := map[string]any{"contentLength": size, "contentMD5": md5}
	if err := c.call(ctx, http.MethodPost, "/files/upload-url", nil, s.tokenHeader(), body, &res); err != nil {
		return UploadURL{}, err
	}
	u, err := c.allowed(res.URL)
	if err != nil {
		return UploadURL{}, err
	}
	res.URL = u
	return res, nil
}

// Put uploads size bytes to a presigned address, with the Content-MD5 the
// address was signed for (upload/remote.ts putFile).
func (c *Client) Put(ctx context.Context, signedURL string, body io.Reader, size int64, md5 string) error {
	if _, err := c.allowed(signedURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, signedURL, body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-MD5", md5)
	res, err := c.storage.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return &StatusError{Path: "file storage", Code: res.StatusCode}
	}
	return nil
}

// NewFile is a file to create (POST /files with id 0; upload/remote.ts
// PostEnteFileRequest): its key sealed with the collection's key, the
// uploaded content and thumbnail, and the encrypted metadata.
type NewFile struct {
	CollectionID        int64          `json:"collectionID"`
	EncryptedKey        string         `json:"encryptedKey"`
	KeyDecryptionNonce  string         `json:"keyDecryptionNonce"`
	File                FileAttributes `json:"file"`
	Thumbnail           FileAttributes `json:"thumbnail"`
	Metadata            FileAttributes `json:"metadata"`
	PublicMagicMetadata *MagicMetadata `json:"pubMagicMetadata,omitempty"`
}

// CreateFile creates an uploaded file and returns it as museum stored it.
func (c *Client) CreateFile(ctx context.Context, s Secrets, f NewFile) (File, error) {
	var res File
	err := c.call(ctx, http.MethodPost, "/files", nil, s.tokenHeader(), f, &res)
	return res, err
}

// MagicUpdate is one file's new magic metadata (UpdateMagicMetadata): its
// Version must be the one museum has.
type MagicUpdate struct {
	ID            int64         `json:"id"`
	MagicMetadata MagicMetadata `json:"magicMetadata"`
}

// UpdateMagicMetadata replaces files' private (PUT /files/magic-metadata)
// or public (PUT /files/public-magic-metadata) magic metadata
// (UpdateMultipleMagicMetadataRequest).
func (c *Client) UpdateMagicMetadata(ctx context.Context, s Secrets, public bool, updates []MagicUpdate) error {
	path := "/files/magic-metadata"
	if public {
		path = "/files/public-magic-metadata"
	}
	return conflict(c.call(ctx, http.MethodPut, path, nil, s.tokenHeader(), map[string]any{"metadataList": updates}, nil))
}

func conflict(err error) error {
	var se *StatusError
	if errors.As(err, &se) && se.Code == http.StatusConflict {
		return ErrConflict
	}
	return err
}

// TrashItem is a file to trash and one of the person's own collections
// holding it (TrashItemRequest).
type TrashItem struct {
	FileID       int64 `json:"fileID"`
	CollectionID int64 `json:"collectionID"`
}

// Trash moves the person's own files to the trash (POST /files/trash,
// TrashRequest): they leave every collection and can be restored from
// Ente's trash until it is emptied.
func (c *Client) Trash(ctx context.Context, s Secrets, items []TrashItem) error {
	return c.call(ctx, http.MethodPost, "/files/trash", nil, s.tokenHeader(), map[string]any{"items": items}, nil)
}

// NewCollection is a collection to create (POST /collections;
// collection.ts createCollection): its key sealed with the master key and
// its name with its key.
type NewCollection struct {
	EncryptedKey        string         `json:"encryptedKey"`
	KeyDecryptionNonce  string         `json:"keyDecryptionNonce"`
	EncryptedName       string         `json:"encryptedName"`
	NameDecryptionNonce string         `json:"nameDecryptionNonce"`
	Type                string         `json:"type"`
	Attributes          map[string]any `json:"attributes"`
	MagicMetadata       *MagicMetadata `json:"magicMetadata,omitempty"`
}

// CreateCollection creates a collection and returns it.
func (c *Client) CreateCollection(ctx context.Context, s Secrets, n NewCollection) (Collection, error) {
	if n.Attributes == nil {
		n.Attributes = map[string]any{}
	}
	var res struct {
		Collection Collection `json:"collection"`
	}
	err := c.call(ctx, http.MethodPost, "/collections", nil, s.tokenHeader(), n, &res)
	return res.Collection, err
}

// CollectionFile is a file's key sealed with a collection's key
// (CollectionFileItem).
type CollectionFile struct {
	ID                 int64  `json:"id"`
	EncryptedKey       string `json:"encryptedKey"`
	KeyDecryptionNonce string `json:"keyDecryptionNonce"`
}

// AddFiles adds the person's own files to a collection they own or
// collaborate on (POST /collections/add-files, AddFilesRequest).
func (c *Client) AddFiles(ctx context.Context, s Secrets, collectionID int64, files []CollectionFile) error {
	body := map[string]any{"collectionID": collectionID, "files": files}
	return c.call(ctx, http.MethodPost, "/collections/add-files", nil, s.tokenHeader(), body, nil)
}

// MoveFiles moves the person's own files between their own collections
// (POST /collections/move-files, MoveFilesRequest): the keys are sealed
// with the destination's key.
func (c *Client) MoveFiles(ctx context.Context, s Secrets, from, to int64, files []CollectionFile) error {
	body := map[string]any{"fromCollectionID": from, "toCollectionID": to, "files": files}
	return c.call(ctx, http.MethodPost, "/collections/move-files", nil, s.tokenHeader(), body, nil)
}

// RemoveFiles takes files out of a collection without touching the files
// (POST /collections/v3/remove-files, RemoveFilesV3Request): for files the
// collection's owner doesn't own (collection.ts
// removeNonCollectionOwnerFiles).
func (c *Client) RemoveFiles(ctx context.Context, s Secrets, collectionID int64, fileIDs []int64) error {
	body := map[string]any{"collectionID": collectionID, "fileIDs": fileIDs}
	return c.call(ctx, http.MethodPost, "/collections/v3/remove-files", nil, s.tokenHeader(), body, nil)
}

// RenameCollection sets a collection's encrypted name (POST
// /collections/rename, RenameRequest).
func (c *Client) RenameCollection(ctx context.Context, s Secrets, collectionID int64, encryptedName, nonce string) error {
	body := map[string]any{"collectionID": collectionID, "encryptedName": encryptedName, "nameDecryptionNonce": nonce}
	return c.call(ctx, http.MethodPost, "/collections/rename", nil, s.tokenHeader(), body, nil)
}

// UpdateCollectionPublicMagicMetadata replaces a collection's public magic
// metadata (PUT /collections/public-magic-metadata,
// UpdateCollectionMagicMetadata): where its description (caption) lives.
func (c *Client) UpdateCollectionPublicMagicMetadata(ctx context.Context, s Secrets, collectionID int64, m MagicMetadata) error {
	body := map[string]any{"id": collectionID, "magicMetadata": m}
	return conflict(c.call(ctx, http.MethodPut, "/collections/public-magic-metadata", nil, s.tokenHeader(), body, nil))
}

// DeleteEmptyCollection deletes a collection the person owns, keeping the
// files (DELETE /collections/v3/:id with keepFiles=true,
// TrashCollectionV3Request): museum refuses unless it is empty, so the
// caller moves its files out first, as Ente's web app does.
func (c *Client) DeleteEmptyCollection(ctx context.Context, s Secrets, collectionID int64) error {
	id := strconv.FormatInt(collectionID, 10)
	q := url.Values{"collectionID": {id}, "keepFiles": {"true"}}
	return c.call(ctx, http.MethodDelete, "/collections/v3/"+id, q, s.tokenHeader(), nil, nil)
}
