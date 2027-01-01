// Package ente talks to museum (Ente's server) the way Ente's apps do: SRP
// login, then the collection and file lists and thumbnails, decrypted with
// the account's keys. Request and response shapes follow Ente's CLI
// (github.com/ente/ente cli/internal/api at commit
// d7115b1ee4e7a98908d029923ed864e3328ae2b9).
package ente

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// clientPackage is the app museum thinks it is talking to (it picks the
// product, Photos, from it).
const clientPackage = "io.ente.photos"

// ErrUnauthorized means museum refused the session token: the person logged
// out everywhere, changed their password, or removed the session.
var ErrUnauthorized = errors.New("ente refused the session token")

// StatusError is any other answer than 2xx from museum.
type StatusError struct {
	Path string
	Code int
}

func (e *StatusError) Error() string { return fmt.Sprintf("ente answered %d to %s", e.Code, e.Path) }

// Client is a museum client. It holds no account: every call takes the
// secrets it needs.
type Client struct {
	base string
	http *http.Client
	// storage fetches signed addresses: no redirects, no overall timeout
	// (originals can take minutes), only storageHosts.
	storage      *http.Client
	storageHosts []string
}

// New makes a client for museum at base (e.g. http://ente-museum.ente.svc:8080)
// that downloads files only from storageHosts.
func New(base string, client *http.Client, storageHosts []string) *Client {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	transport := client.Transport
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ResponseHeaderTimeout = 30 * time.Second
		transport = t
	}
	storage := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{base: base, http: client, storage: storage, storageHosts: storageHosts}
}

// Secrets are what a linked account needs: its session token and keys. They
// are never logged.
type Secrets struct {
	UserID    int64  `json:"userID"`
	Token     []byte `json:"token"`
	MasterKey []byte `json:"masterKey"`
	SecretKey []byte `json:"secretKey"`
	PublicKey []byte `json:"publicKey"`
}

// tokenHeader is the token as Ente's apps send it (X-Auth-Token).
func (s Secrets) tokenHeader() string { return base64.URLEncoding.EncodeToString(s.Token) }

// maxJSON bounds a JSON answer; a diff page of 1000 files is a few MB.
const maxJSON = 64 << 20

// call sends a JSON request (body may be nil) and decodes the answer into out
// (may be nil). token is "" for the public login calls.
func (c *Client) call(ctx context.Context, method, path string, query url.Values, token string, body, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return err
	}
	req.Header.Set("X-Client-Package", clientPackage)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Auth-Token", token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized && token != "":
		return ErrUnauthorized
	case res.StatusCode < 200 || res.StatusCode > 299:
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
		return &StatusError{Path: path, Code: res.StatusCode}
	case out == nil:
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, maxJSON)).Decode(out)
}

// MagicMetadata is an encrypted JSON object next to a file or collection.
type MagicMetadata struct {
	Version int    `json:"version,omitempty"`
	Count   int    `json:"count,omitempty"`
	Data    string `json:"data,omitempty"`
	Header  string `json:"header,omitempty"`
}

// Collection is an album as museum lists it (everything encrypted).
type Collection struct {
	ID                  int64            `json:"id"`
	Owner               CollectionUser   `json:"owner"`
	EncryptedKey        string           `json:"encryptedKey"`
	KeyDecryptionNonce  string           `json:"keyDecryptionNonce,omitempty"`
	Name                string           `json:"name"`
	EncryptedName       string           `json:"encryptedName"`
	NameDecryptionNonce string           `json:"nameDecryptionNonce"`
	Type                string           `json:"type"`
	Sharees             []CollectionUser `json:"sharees"`
	UpdationTime        int64            `json:"updationTime"`
	IsDeleted           bool             `json:"isDeleted,omitempty"`
	MagicMetadata       *MagicMetadata   `json:"magicMetadata,omitempty"`
	PublicMagicMetadata *MagicMetadata   `json:"pubMagicMetadata,omitempty"`
	SharedMagicMetadata *MagicMetadata   `json:"sharedMagicMetadata,omitempty"`
}

// CollectionUser is a collection's owner or one of its sharees.
type CollectionUser struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	// Role is a sharee's: VIEWER, COLLABORATOR or ADMIN.
	Role string `json:"role,omitempty"`
}

// FileAttributes is one encrypted part of a file (content, thumbnail,
// metadata).
type FileAttributes struct {
	// ObjectKey names the uploaded object (content and thumbnail, on upload).
	ObjectKey        string `json:"objectKey,omitempty"`
	EncryptedData    string `json:"encryptedData,omitempty"`
	DecryptionHeader string `json:"decryptionHeader"`
	Size             int64  `json:"size,omitempty"`
}

// File is a file as a collection's diff lists it (everything encrypted).
type File struct {
	ID                  int64          `json:"id"`
	OwnerID             int64          `json:"ownerID"`
	CollectionID        int64          `json:"collectionID"`
	EncryptedKey        string         `json:"encryptedKey"`
	KeyDecryptionNonce  string         `json:"keyDecryptionNonce"`
	File                FileAttributes `json:"file"`
	Thumbnail           FileAttributes `json:"thumbnail"`
	Metadata            FileAttributes `json:"metadata"`
	IsDeleted           bool           `json:"isDeleted"`
	UpdationTime        int64          `json:"updationTime"`
	MagicMetadata       *MagicMetadata `json:"magicMetadata,omitempty"`
	PublicMagicMetadata *MagicMetadata `json:"pubMagicMetadata,omitempty"`
	Info                *FileInfo      `json:"info,omitempty"`
}

// FileInfo has the sizes museum knows.
type FileInfo struct {
	FileSize int64 `json:"fileSize,omitempty"`
}

// Removed says the file left this collection (deleted, trashed or moved).
func (f File) Removed() bool { return f.IsDeleted || f.File.EncryptedData == "-" }

// Collections lists the collections changed since sinceTime (microseconds).
func (c *Client) Collections(ctx context.Context, s Secrets, sinceTime int64) ([]Collection, error) {
	var res struct {
		Collections []Collection `json:"collections"`
	}
	q := url.Values{"sinceTime": {strconv.FormatInt(sinceTime, 10)}}
	err := c.call(ctx, http.MethodGet, "/collections/v2", q, s.tokenHeader(), nil, &res)
	return res.Collections, err
}

// Diff lists one page of a collection's files changed since sinceTime.
func (c *Client) Diff(ctx context.Context, s Secrets, collectionID, sinceTime int64) (files []File, hasMore bool, err error) {
	var res struct {
		Files   []File `json:"diff"`
		HasMore bool   `json:"hasMore"`
	}
	q := url.Values{"sinceTime": {strconv.FormatInt(sinceTime, 10)}, "collectionID": {strconv.FormatInt(collectionID, 10)}}
	err = c.call(ctx, http.MethodGet, "/collections/v2/diff", q, s.tokenHeader(), nil, &res)
	return res.Files, res.HasMore, err
}

// maxThumbnail bounds an encrypted thumbnail download (Ente keeps them small).
const maxThumbnail = 2 << 20

// SafeError describes err for the logs: a failed request names its
// operation and host only, never the path or query (signed addresses carry
// signatures, the login's attributes query carries the email).
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		host := "?"
		if u, perr := url.Parse(ue.URL); perr == nil {
			host = u.Host
		}
		reason := "failed"
		switch {
		case ue.Timeout():
			reason = "timed out"
		case errors.Is(ue.Err, context.Canceled):
			reason = "canceled"
		default:
			var op *net.OpError
			if errors.As(ue.Err, &op) {
				reason = op.Op + " failed"
			}
		}
		return ue.Op + " " + host + ": " + reason
	}
	return err.Error()
}

// ErrStorageHost means museum handed out an address outside the allowed
// storage hosts: it is never fetched.
var ErrStorageHost = errors.New("ente gave a storage address outside the allowed hosts")

// signedURL asks museum (path) for a signed storage address and checks it.
func (c *Client) signedURL(ctx context.Context, s Secrets, path string) (string, error) {
	var res struct {
		URL string `json:"url"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, s.tokenHeader(), nil, &res); err != nil {
		return "", err
	}
	return c.allowed(res.URL)
}

// allowed accepts only https addresses on the allowed storage hosts.
func (c *Client) allowed(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		return "", ErrStorageHost
	}
	host := strings.ToLower(u.Host)
	for _, h := range c.storageHosts {
		if h == host || (h == strings.ToLower(u.Hostname()) && (u.Port() == "" || u.Port() == "443")) {
			return u.String(), nil
		}
	}
	return "", ErrStorageHost
}

// Thumbnail downloads a file's encrypted thumbnail: museum gives a signed
// storage address, fetched without the token.
func (c *Client) Thumbnail(ctx context.Context, s Secrets, fileID int64) ([]byte, error) {
	u, err := c.signedURL(ctx, s, "/files/preview/v2/"+strconv.FormatInt(fileID, 10))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	body, _, err := c.Open(ctx, u, 0, -1)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, maxThumbnail+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxThumbnail {
		return nil, errors.New("the thumbnail is too large")
	}
	return b, nil
}

// FileURL asks museum for a signed storage address of a file's encrypted
// content.
func (c *Client) FileURL(ctx context.Context, s Secrets, fileID int64) (string, error) {
	return c.signedURL(ctx, s, "/files/download/v3/"+strconv.FormatInt(fileID, 10))
}

// Open downloads bytes start to end (included; -1: to the end) of the
// encrypted content at a signed address, and returns the content's total
// size. The caller closes the body.
func (c *Client) Open(ctx context.Context, signedURL string, start, end int64) (io.ReadCloser, int64, error) {
	if _, err := c.allowed(signedURL); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, signedURL, nil)
	if err != nil {
		return nil, 0, err
	}
	ranged := start > 0 || end >= 0
	if ranged {
		r := "bytes=" + strconv.FormatInt(start, 10) + "-"
		if end >= 0 {
			r += strconv.FormatInt(end, 10)
		}
		req.Header.Set("Range", r)
	}
	res, err := c.storage.Do(req)
	if err != nil {
		return nil, 0, err
	}
	total := res.ContentLength
	switch {
	case ranged && res.StatusCode == http.StatusPartialContent:
		total = rangeTotal(res.Header.Get("Content-Range"))
	case res.StatusCode == http.StatusOK && start == 0:
		// A server that ignores Range sends everything: cut it below.
	default:
		res.Body.Close()
		return nil, 0, &StatusError{Path: "file storage", Code: res.StatusCode}
	}
	if total < 0 {
		res.Body.Close()
		return nil, 0, errors.New("file storage sent no size")
	}
	limit := total - start
	if end >= 0 {
		limit = min(limit, end-start+1)
	}
	return readCloser{io.LimitReader(res.Body, limit), res.Body}, total, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// rangeTotal reads the total of "bytes a-b/total" (-1 when unknown).
func rangeTotal(h string) int64 {
	i := strings.LastIndexByte(h, '/')
	if i < 0 {
		return -1
	}
	n, err := strconv.ParseInt(h[i+1:], 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// Logout ends the session on museum: the token stops working everywhere.
func (c *Client) Logout(ctx context.Context, s Secrets) error {
	err := c.call(ctx, http.MethodPost, "/users/logout", nil, s.tokenHeader(), nil, nil)
	if errors.Is(err, ErrUnauthorized) {
		return nil // already gone
	}
	return err
}
