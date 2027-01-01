package fakemuseum

// museum's write endpoints, with museum's rules where the bridge relies on
// them: ownership, roles, magic metadata versions, uploads signed for a
// length and MD5, deleting only empty collections with keepFiles.

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/entecrypto"
)

type upload struct {
	owner int64
	size  int64
	md5   string
	data  []byte
}

// Calls lists the museum requests made after login ("METHOD /path").
func (m *Museum) Calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.calls...)
}

// Trashed says the file was moved to the trash.
func (m *Museum) Trashed(id int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.trashed[id]
}

// Uploaded returns an uploaded object's bytes (encrypted).
func (m *Museum) Uploaded() map[string][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]byte{}
	for k, u := range m.uploads {
		out[k] = u.data
	}
	return out
}

// FileIn lists the ids of the files in a collection (not removed).
func (m *Museum) FileIn(c *Collection) []int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []int64
	for id, f := range m.files[c.ID] {
		if !f.IsDeleted {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// Deleted says the collection was deleted.
func (m *Museum) Deleted(c *Collection) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return c.byViewer[c.Owner.ID].IsDeleted
}

// ByID finds a collection by id.
func (m *Museum) ByID(id int64) *Collection {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.collections[id]
}

// FileMagic decrypts a file's private (public false) or public magic
// metadata, and its version.
func (m *Museum) FileMagic(id int64, public bool) (map[string]any, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, f := m.fileKey(id)
	if f == nil {
		return nil, 0
	}
	mm := f.MagicMetadata
	if public {
		mm = f.PublicMagicMetadata
	}
	if mm == nil {
		return nil, 0
	}
	var out map[string]any
	b, err := entecrypto.DecryptChaChaBase64(mm.Data, key, mm.Header)
	if err != nil || json.Unmarshal(b, &out) != nil || len(out) != mm.Count {
		panic("bad magic metadata")
	}
	return out, mm.Version
}

func decodeBody(r *http.Request, v any) bool {
	return json.NewDecoder(r.Body).Decode(v) == nil
}

// role is the account's role in a collection ("" when it doesn't see it).
func role(c *Collection, a *Account) string {
	if c.Owner.ID == a.ID {
		return "OWNER"
	}
	for _, s := range c.byViewer[c.Owner.ID].Sharees {
		if s.ID == a.ID {
			return s.Role
		}
	}
	return ""
}

// touch bumps a collection for every viewer, after change applies to each
// viewer's copy.
func (m *Museum) touch(c *Collection, change func(*ente.Collection)) {
	t := m.tick()
	for viewer, vc := range c.byViewer {
		if change != nil {
			change(&vc)
		}
		vc.UpdationTime = t
		c.byViewer[viewer] = vc
	}
}

// ownedFile finds a file the account owns, with its key.
func (m *Museum) ownedFile(a *Account, id int64) ([]byte, *file) {
	key, f := m.fileKey(id)
	if f == nil || f.OwnerID != a.ID {
		return nil, nil
	}
	return key, f
}

// copies lists every collection's copy of a file (removed ones included).
func (m *Museum) copies(id int64) []*file {
	var out []*file
	for _, files := range m.files {
		if f := files[id]; f != nil {
			out = append(out, f)
		}
	}
	return out
}

// openItem opens a CollectionFileItem's key with the collection's key: it
// must be the file's real key.
func openItem(c *Collection, it ente.CollectionFile, want []byte) bool {
	key, err := entecrypto.SecretBoxOpenBase64(it.EncryptedKey, it.KeyDecryptionNonce, c.Key)
	return err == nil && string(key) == string(want)
}

func (m *Museum) serveWrites(w http.ResponseWriter, r *http.Request, a *Account) bool {
	p := r.URL.Path
	switch {
	case p == "/files/upload-url" && r.Method == http.MethodPost:
		var req struct {
			ContentLength int64  `json:"contentLength"`
			ContentMD5    string `json:"contentMD5"`
		}
		if !decodeBody(r, &req) || req.ContentLength <= 0 || req.ContentMD5 == "" {
			writeJSON(w, http.StatusBadRequest, nil)
			return true
		}
		key := fmt.Sprintf("%d/%d", a.ID, m.id())
		m.uploads[key] = upload{owner: a.ID, size: req.ContentLength, md5: req.ContentMD5}
		base := m.Storage.URL
		if m.StorageBase != "" {
			base = m.StorageBase
		}
		writeJSON(w, http.StatusOK, ente.UploadURL{ObjectKey: key, URL: base + "/upload/" + key + "?X-Amz-Signature=sekrit"})
	case p == "/files/upload-urls", p == "/files/multipart-upload-urls":
		writeJSON(w, http.StatusGone, nil)
	case p == "/files" && r.Method == http.MethodPost:
		m.createFile(w, r, a)
	case (p == "/files/magic-metadata" || p == "/files/public-magic-metadata") && r.Method == http.MethodPut:
		m.updateMagic(w, r, a, p == "/files/public-magic-metadata")
	case p == "/files/trash" && r.Method == http.MethodPost:
		m.trash(w, r, a)
	case p == "/collections" && r.Method == http.MethodPost:
		m.createCollection(w, r, a)
	case p == "/collections/add-files" && r.Method == http.MethodPost:
		m.addFiles(w, r, a)
	case p == "/collections/move-files" && r.Method == http.MethodPost:
		m.moveFiles(w, r, a)
	case p == "/collections/v3/remove-files" && r.Method == http.MethodPost:
		m.removeFiles(w, r, a)
	case p == "/collections/rename" && r.Method == http.MethodPost:
		m.rename(w, r, a)
	case p == "/collections/public-magic-metadata" && r.Method == http.MethodPut:
		m.collectionMagic(w, r, a)
	case strings.HasPrefix(p, "/collections/v3/") && r.Method == http.MethodDelete:
		m.deleteCollection(w, r, a)
	default:
		return false
	}
	return true
}

// serveUpload takes a PUT to an upload address: the length and MD5 must be
// the ones it was signed for.
func (m *Museum) serveUpload(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.storageCalls = append(m.storageCalls, "PUT "+r.URL.Path)
	key := strings.TrimPrefix(r.URL.Path, "/upload/")
	u, ok := m.uploads[key]
	sum := md5.Sum(data)
	if !ok || u.data != nil || r.URL.Query().Get("X-Amz-Signature") != "sekrit" {
		http.Error(w, "no such upload", http.StatusForbidden)
		return
	}
	if int64(len(data)) != u.size || r.Header.Get("Content-MD5") != u.md5 || base64.StdEncoding.EncodeToString(sum[:]) != u.md5 {
		http.Error(w, "BadDigest", http.StatusBadRequest)
		return
	}
	u.data = data
	m.uploads[key] = u
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) object(a *Account, key string) []byte {
	u, ok := m.uploads[key]
	if !ok || u.owner != a.ID || u.data == nil {
		return nil
	}
	return u.data
}

func (m *Museum) createFile(w http.ResponseWriter, r *http.Request, a *Account) {
	var req ente.NewFile
	if !decodeBody(r, &req) {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	c := m.collections[req.CollectionID]
	content, thumb := m.object(a, req.File.ObjectKey), m.object(a, req.Thumbnail.ObjectKey)
	if c == nil || c.Owner.ID != a.ID || content == nil || thumb == nil || req.Metadata.EncryptedData == "" ||
		int64(len(content)) != req.File.Size || int64(len(thumb)) != req.Thumbnail.Size {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	key, err := entecrypto.SecretBoxOpenBase64(req.EncryptedKey, req.KeyDecryptionNonce, c.Key)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	f := &file{
		File: ente.File{
			ID: m.id(), OwnerID: a.ID,
			File:                ente.FileAttributes{DecryptionHeader: req.File.DecryptionHeader},
			Thumbnail:           ente.FileAttributes{DecryptionHeader: req.Thumbnail.DecryptionHeader},
			Metadata:            req.Metadata,
			PublicMagicMetadata: req.PublicMagicMetadata,
			Info:                &ente.FileInfo{FileSize: int64(len(content))},
		},
		content: content, thumb: thumb,
	}
	if f.PublicMagicMetadata != nil {
		f.PublicMagicMetadata.Version = 1
	}
	m.addToLocked(c, f, key)
	writeJSON(w, http.StatusOK, m.files[c.ID][f.ID].File)
}

func (m *Museum) updateMagic(w http.ResponseWriter, r *http.Request, a *Account, public bool) {
	var req struct {
		MetadataList []ente.MagicUpdate `json:"metadataList"`
	}
	if !decodeBody(r, &req) || len(req.MetadataList) == 0 {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	for _, u := range req.MetadataList {
		_, f := m.ownedFile(a, u.ID)
		if f == nil {
			writeJSON(w, http.StatusForbidden, nil)
			return
		}
		cur := f.MagicMetadata
		if public {
			cur = f.PublicMagicMetadata
		}
		if cur != nil && cur.Version != u.MagicMetadata.Version {
			writeJSON(w, http.StatusConflict, map[string]string{"code": "VERSION_MISMATCH"})
			return
		}
	}
	for _, u := range req.MetadataList {
		mm := u.MagicMetadata
		mm.Version++
		t := m.tick()
		for _, f := range m.copies(u.ID) {
			cp := mm
			if public {
				f.PublicMagicMetadata = &cp
			} else {
				f.MagicMetadata = &cp
			}
			if !f.IsDeleted {
				f.UpdationTime = t
				m.touch(m.collections[f.CollectionID], nil)
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) trash(w http.ResponseWriter, r *http.Request, a *Account) {
	var req struct {
		Items []ente.TrashItem `json:"items"`
	}
	if !decodeBody(r, &req) || len(req.Items) == 0 {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	seen := map[int64]bool{}
	for _, it := range req.Items {
		c := m.collections[it.CollectionID]
		_, f := m.ownedFile(a, it.FileID)
		if seen[it.FileID] || f == nil || c == nil || c.Owner.ID != a.ID {
			writeJSON(w, http.StatusForbidden, nil)
			return
		}
		seen[it.FileID] = true
	}
	for _, it := range req.Items {
		m.trashed[it.FileID] = true
		for _, f := range m.copies(it.FileID) {
			if !f.IsDeleted {
				f.IsDeleted, f.UpdationTime = true, m.tick()
				m.touch(m.collections[f.CollectionID], nil)
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) createCollection(w http.ResponseWriter, r *http.Request, a *Account) {
	var req ente.NewCollection
	if !decodeBody(r, &req) || req.Type == "" || req.EncryptedName == "" {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	key, err := entecrypto.SecretBoxOpenBase64(req.EncryptedKey, req.KeyDecryptionNonce, a.MasterKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	if req.Type == "favorites" || req.Type == "uncategorized" {
		for _, c := range m.collections {
			if c.Owner.ID == a.ID && c.byViewer[a.ID].Type == req.Type && !c.byViewer[a.ID].IsDeleted {
				writeJSON(w, http.StatusConflict, nil) // museum keeps one of each
				return
			}
		}
	}
	c := &Collection{ID: m.id(), Key: key, Owner: a, byViewer: map[int64]ente.Collection{}}
	ec := ente.Collection{
		ID: c.ID, Owner: ente.CollectionUser{ID: a.ID, Email: a.Email}, EncryptedKey: req.EncryptedKey, KeyDecryptionNonce: req.KeyDecryptionNonce,
		EncryptedName: req.EncryptedName, NameDecryptionNonce: req.NameDecryptionNonce, Type: req.Type, UpdationTime: m.tick(),
		MagicMetadata: req.MagicMetadata,
	}
	c.byViewer[a.ID] = ec
	m.collections[c.ID] = c
	m.files[c.ID] = map[int64]*file{}
	writeJSON(w, http.StatusOK, map[string]any{"collection": ec})
}

func (m *Museum) addFiles(w http.ResponseWriter, r *http.Request, a *Account) {
	var req struct {
		CollectionID int64                 `json:"collectionID"`
		Files        []ente.CollectionFile `json:"files"`
	}
	if !decodeBody(r, &req) {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	c := m.collections[req.CollectionID]
	if c == nil || !slices.Contains([]string{"OWNER", "COLLABORATOR", "ADMIN"}, role(c, a)) {
		writeJSON(w, http.StatusForbidden, nil)
		return
	}
	for _, it := range req.Files {
		key, f := m.ownedFile(a, it.ID)
		if f == nil || !openItem(c, it, key) {
			writeJSON(w, http.StatusForbidden, nil)
			return
		}
	}
	for _, it := range req.Files {
		key, f := m.ownedFile(a, it.ID)
		m.addToLocked(c, f, key)
	}
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) moveFiles(w http.ResponseWriter, r *http.Request, a *Account) {
	var req struct {
		From  int64                 `json:"fromCollectionID"`
		To    int64                 `json:"toCollectionID"`
		Files []ente.CollectionFile `json:"files"`
	}
	if !decodeBody(r, &req) {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	from, to := m.collections[req.From], m.collections[req.To]
	if from == nil || to == nil || from.Owner.ID != a.ID || to.Owner.ID != a.ID || req.From == req.To {
		writeJSON(w, http.StatusForbidden, nil)
		return
	}
	for _, it := range req.Files {
		key, f := m.ownedFile(a, it.ID)
		src := m.files[req.From][it.ID]
		if f == nil || src == nil || src.IsDeleted || !openItem(to, it, key) {
			writeJSON(w, http.StatusBadRequest, nil)
			return
		}
	}
	for _, it := range req.Files {
		key, f := m.ownedFile(a, it.ID)
		if dst := m.files[req.To][it.ID]; dst == nil || dst.IsDeleted {
			m.addToLocked(to, f, key)
		}
		m.removeLocked(from, it.ID)
	}
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) removeLocked(c *Collection, id int64) {
	f := m.files[c.ID][id]
	f.IsDeleted, f.UpdationTime = true, m.tick()
	f.EncryptedKey, f.KeyDecryptionNonce = "", ""
	m.touch(c, nil)
}

// removeFiles follows museum's isRemoveAllowed: the owner or an admin may
// take out others' files, anyone their own; nobody the owner's files from
// the owner's album but the owner.
func (m *Museum) removeFiles(w http.ResponseWriter, r *http.Request, a *Account) {
	var req struct {
		CollectionID int64   `json:"collectionID"`
		FileIDs      []int64 `json:"fileIDs"`
	}
	if !decodeBody(r, &req) {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	c := m.collections[req.CollectionID]
	if c == nil || role(c, a) == "" {
		writeJSON(w, http.StatusForbidden, nil)
		return
	}
	rl := role(c, a)
	for _, id := range req.FileIDs {
		f := m.files[c.ID][id]
		if f == nil || f.IsDeleted {
			continue
		}
		switch {
		case f.OwnerID == c.Owner.ID:
			// museum moves the owner's own files instead (move-files).
			writeJSON(w, http.StatusForbidden, nil)
			return
		case f.OwnerID != a.ID && rl != "OWNER" && rl != "ADMIN":
			writeJSON(w, http.StatusForbidden, nil)
			return
		}
	}
	for _, id := range req.FileIDs {
		if f := m.files[c.ID][id]; f != nil && !f.IsDeleted {
			m.removeLocked(c, id)
		}
	}
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) rename(w http.ResponseWriter, r *http.Request, a *Account) {
	var req struct {
		CollectionID        int64  `json:"collectionID"`
		EncryptedName       string `json:"encryptedName"`
		NameDecryptionNonce string `json:"nameDecryptionNonce"`
	}
	if !decodeBody(r, &req) {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	c := m.collections[req.CollectionID]
	if c == nil || c.Owner.ID != a.ID {
		writeJSON(w, http.StatusForbidden, nil)
		return
	}
	if _, err := entecrypto.SecretBoxOpenBase64(req.EncryptedName, req.NameDecryptionNonce, c.Key); err != nil {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	m.touch(c, func(vc *ente.Collection) {
		vc.EncryptedName, vc.NameDecryptionNonce = req.EncryptedName, req.NameDecryptionNonce
	})
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) collectionMagic(w http.ResponseWriter, r *http.Request, a *Account) {
	var req struct {
		ID            int64              `json:"id"`
		MagicMetadata ente.MagicMetadata `json:"magicMetadata"`
	}
	if !decodeBody(r, &req) {
		writeJSON(w, http.StatusBadRequest, nil)
		return
	}
	c := m.collections[req.ID]
	if c == nil || c.Owner.ID != a.ID {
		writeJSON(w, http.StatusForbidden, nil)
		return
	}
	if cur := c.byViewer[a.ID].PublicMagicMetadata; cur != nil && cur.Version != req.MagicMetadata.Version {
		writeJSON(w, http.StatusConflict, nil)
		return
	}
	mm := req.MagicMetadata
	mm.Version++
	m.touch(c, func(vc *ente.Collection) { cp := mm; vc.PublicMagicMetadata = &cp })
	w.WriteHeader(http.StatusOK)
}

func (m *Museum) deleteCollection(w http.ResponseWriter, r *http.Request, a *Account) {
	id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/collections/v3/"), 10, 64)
	q := r.URL.Query()
	c := m.collections[id]
	if c == nil || c.Owner.ID != a.ID || q.Get("collectionID") != strconv.FormatInt(id, 10) {
		writeJSON(w, http.StatusForbidden, nil)
		return
	}
	if q.Get("keepFiles") != "true" {
		// The bridge must never ask museum to trash an album's files.
		writeJSON(w, http.StatusTeapot, nil)
		return
	}
	for _, f := range m.files[id] {
		if !f.IsDeleted {
			writeJSON(w, http.StatusBadRequest, map[string]string{"message": "collection is not empty"})
			return
		}
	}
	m.touch(c, func(vc *ente.Collection) { vc.IsDeleted = true })
	w.WriteHeader(http.StatusOK)
}

// BumpMagic moves a file's magic metadata version on, as another app's
// change would.
func (m *Museum) BumpMagic(id int64, public bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.copies(id) {
		mm := f.MagicMetadata
		if public {
			mm = f.PublicMagicMetadata
		}
		if mm != nil {
			cp := *mm
			cp.Version++
			if public {
				f.PublicMagicMetadata = &cp
			} else {
				f.MagicMetadata = &cp
			}
		}
		if !f.IsDeleted {
			f.UpdationTime = m.tick()
			m.touch(m.collections[f.CollectionID], nil)
		}
	}
}
