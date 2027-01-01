// Package fakemuseum is a small museum (Ente's server) and its file storage
// for tests: SRP login with go-srp's server side, two-factor codes,
// collections, diffs, thumbnails, originals (with Range) and logout, all
// encrypted the way Ente's apps encrypt them.
package fakemuseum

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kong/go-srp"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/entecrypto"
)

// Argon limits small enough for tests.
const (
	memLimit = 64 * 1024
	opsLimit = 1
)

// Account is an Ente account.
type Account struct {
	ID        int64
	Email     string
	Password  string
	MasterKey []byte
	SecretKey []byte
	PublicKey []byte
	// TOTP, when set, is the two-factor code the account asks for.
	TOTP     string
	EmailMFA bool
	Passkey  bool
	// MemLimit and OpsLimit, when set, are the Argon2 settings museum
	// announces (the login is expected to refuse them before deriving).
	MemLimit, OpsLimit int
	// BadB makes museum answer the SRP session with B = N (invalid).
	BadB bool

	kekSalt, srpSalt, srpUserID string
	verifier                    []byte
	encKey, encKeyNonce         string
	encSecret, encSecretNonce   string
}

// Collection is a collection in the fake museum.
type Collection struct {
	ID    int64
	Key   []byte
	Owner *Account
	// byViewer is the collection as each account that sees it gets it.
	byViewer map[int64]ente.Collection
}

type file struct {
	ente.File
	content, thumb []byte
}

// Museum is the fake server.
type Museum struct {
	// Server is museum (http); Storage serves the signed addresses (https).
	Server  *httptest.Server
	Storage *httptest.Server
	// StorageBase, when set, replaces the storage address museum hands out.
	StorageBase string
	// PageSize is the diff page size (small, to exercise hasMore).
	PageSize int

	mu           sync.Mutex
	clock        int64
	nextID       int64
	accounts     map[string]*Account
	tokens       map[string]*Account
	srpSessions  map[string]srpSession
	twoFactor    map[string]*Account
	collections  map[int64]*Collection
	files        map[int64]map[int64]*file // collection → file id → file
	loggedOut    map[string]bool
	storageCalls []string
	// calls records museum requests after login ("METHOD /path");
	// uploads are the objects put through upload addresses.
	calls   []string
	uploads map[string]upload
	trashed map[int64]bool
}

type srpSession struct {
	account *Account
	server  *srp.SRPServer
}

// New starts a fake museum and storage. Close them with Close.
func New() *Museum {
	m := &Museum{
		PageSize: 2, clock: 1_700_000_000_000_000, nextID: 1000,
		accounts: map[string]*Account{}, tokens: map[string]*Account{}, srpSessions: map[string]srpSession{},
		twoFactor: map[string]*Account{}, collections: map[int64]*Collection{}, files: map[int64]map[int64]*file{},
		loggedOut: map[string]bool{}, uploads: map[string]upload{}, trashed: map[int64]bool{},
	}
	m.Server = httptest.NewServer(http.HandlerFunc(m.serveMuseum))
	m.Storage = httptest.NewTLSServer(http.HandlerFunc(m.serveStorage))
	return m
}

// Close stops the servers.
func (m *Museum) Close() {
	m.Server.Close()
	m.Storage.Close()
}

// StorageHost is the storage's host:port, to allow it.
func (m *Museum) StorageHost() string { return strings.TrimPrefix(m.Storage.URL, "https://") }

// Client returns an ente.Client for this museum that trusts its storage.
func (m *Museum) Client() *ente.Client {
	return ente.New(m.Server.URL, &http.Client{Transport: m.Storage.Client().Transport, Timeout: 30 * time.Second}, []string{m.StorageHost()})
}

func (m *Museum) tick() int64 {
	m.clock += 1000
	return m.clock
}

func (m *Museum) id() int64 {
	m.nextID++
	return m.nextID
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// SecretBox encrypts with a random nonce, like libsodium's secretbox.
func SecretBox(msg, key []byte) (cipher, nonce string) {
	var n [24]byte
	var k [32]byte
	copy(n[:], random(24))
	copy(k[:], key)
	return b64(secretbox.Seal(nil, msg, &n, &k)), b64(n[:])
}

// SealedBox encrypts to a public key, like libsodium's crypto_box_seal.
func SealedBox(msg, publicKey []byte) []byte {
	var pk [32]byte
	copy(pk[:], publicKey)
	out, err := box.SealAnonymous(nil, msg, &pk, rand.Reader)
	if err != nil {
		panic(err)
	}
	return out
}

// Stream encrypts data like Ente encrypts files: secretstream chunks of
// entecrypto.PlainChunkSize, the last tagged final.
func Stream(data, key []byte) (cipher, header []byte) {
	enc, header, err := entecrypto.NewEncryptor(key)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	for {
		n := min(len(data), entecrypto.PlainChunkSize)
		tag := byte(entecrypto.TagMessage)
		if n == len(data) {
			tag = entecrypto.TagFinal
		}
		c, err := enc.Push(data[:n], tag)
		if err != nil {
			panic(err)
		}
		out.Write(c)
		data = data[n:]
		if tag == entecrypto.TagFinal {
			return out.Bytes(), header
		}
	}
}

func magic(v any, key []byte) *ente.MagicMetadata {
	b, _ := json.Marshal(v)
	c, h := Stream(b, key)
	return &ente.MagicMetadata{Version: 1, Count: 1, Data: b64(c), Header: b64(h)}
}

// AddAccount creates an account with its keys and SRP verifier.
func (m *Museum) AddAccount(email, password string) *Account {
	m.mu.Lock()
	defer m.mu.Unlock()
	pub, sec, err := box.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	a := &Account{
		ID: m.id(), Email: email, Password: password, MasterKey: random(32), SecretKey: sec[:], PublicKey: pub[:],
		kekSalt: b64(random(16)), srpSalt: b64(random(16)), srpUserID: fmt.Sprintf("srp-%d", m.nextID),
	}
	kek, err := entecrypto.DeriveArgonKey(password, a.kekSalt, memLimit, opsLimit)
	if err != nil {
		panic(err)
	}
	salt, _ := base64.StdEncoding.DecodeString(a.srpSalt)
	a.verifier = srp.ComputeVerifier(srp.GetParams(4096), salt, []byte(a.srpUserID), entecrypto.DeriveLoginKey(kek))
	a.encKey, a.encKeyNonce = SecretBox(a.MasterKey, kek)
	a.encSecret, a.encSecretNonce = SecretBox(a.SecretKey, a.MasterKey)
	m.accounts[email] = a
	return a
}

// CollectionOptions are a collection's settings.
type CollectionOptions struct {
	Type     string // "album" by default, or "favorites", "uncategorized"
	Hidden   bool   // the default hidden collection
	Archived bool
}

// AddCollection creates a collection owned by owner.
func (m *Museum) AddCollection(owner *Account, name string, o CollectionOptions) *Collection {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := &Collection{ID: m.id(), Key: random(32), Owner: owner, byViewer: map[int64]ente.Collection{}}
	if o.Type == "" {
		o.Type = "album"
	}
	encKey, nonce := SecretBox(c.Key, owner.MasterKey)
	encName, nameNonce := SecretBox([]byte(name), c.Key)
	ec := ente.Collection{
		ID: c.ID, Owner: ente.CollectionUser{ID: owner.ID, Email: owner.Email}, EncryptedKey: encKey, KeyDecryptionNonce: nonce,
		EncryptedName: encName, NameDecryptionNonce: nameNonce, Type: o.Type, UpdationTime: m.tick(),
	}
	meta := map[string]int{}
	if o.Hidden {
		meta["subType"] = 2
		meta["visibility"] = 2
	}
	if o.Archived {
		meta["visibility"] = 1
	}
	if len(meta) > 0 {
		ec.MagicMetadata = magic(meta, c.Key)
	}
	c.byViewer[owner.ID] = ec
	m.collections[c.ID] = c
	m.files[c.ID] = map[int64]*file{}
	return c
}

// Collection finds a collection by name (decrypting each with its key).
func (m *Museum) Collection(name string) *Collection {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.collections {
		ec := c.byViewer[c.Owner.ID]
		enc, _ := base64.StdEncoding.DecodeString(ec.EncryptedName)
		nonce, _ := base64.StdEncoding.DecodeString(ec.NameDecryptionNonce)
		var n [24]byte
		var k [32]byte
		copy(n[:], nonce)
		copy(k[:], c.Key)
		if got, ok := secretbox.Open(nil, enc, &n, &k); ok && string(got) == name {
			return c
		}
	}
	return nil
}

// Share shares a collection with another account, as a viewer.
func (m *Museum) Share(c *Collection, with *Account) { m.ShareAs(c, with, "VIEWER") }

// ShareAs shares a collection with another account with a role (VIEWER,
// COLLABORATOR, ADMIN).
func (m *Museum) ShareAs(c *Collection, with *Account, role string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	owned := c.byViewer[c.Owner.ID]
	owned.Sharees = append(owned.Sharees, ente.CollectionUser{ID: with.ID, Email: with.Email, Role: role})
	owned.UpdationTime = m.tick()
	c.byViewer[c.Owner.ID] = owned
	shared := owned
	shared.EncryptedKey, shared.KeyDecryptionNonce, shared.MagicMetadata = b64(SealedBox(c.Key, with.PublicKey)), "", nil
	c.byViewer[with.ID] = shared
}

// FileSpec describes a file to add.
type FileSpec struct {
	Name     string
	Taken    time.Time
	Lat, Lng *float64
	Video    bool
	Live     bool
	Content  []byte
	Thumb    []byte
	// Pub is public magic metadata (editedTime, lat/long, caption, w/h…).
	Pub map[string]any
	// Private is private magic metadata (visibility).
	Private map[string]any
}

// AddFile adds a file owned by the collection's owner; it returns its id.
func (m *Museum) AddFile(c *Collection, spec FileSpec) int64 {
	m.mu.Lock()
	id := m.id()
	m.mu.Unlock()
	key := random(32)
	fileType := ente.FileTypeImage
	if spec.Video {
		fileType = ente.FileTypeVideo
	}
	if spec.Live {
		fileType = ente.FileTypeLive
	}
	meta := map[string]any{"title": spec.Name, "creationTime": spec.Taken.UnixMicro(), "modificationTime": spec.Taken.UnixMicro(), "fileType": fileType}
	if spec.Lat != nil {
		meta["latitude"], meta["longitude"] = *spec.Lat, *spec.Lng
	}
	if spec.Video {
		meta["duration"] = 12
	}
	if spec.Content != nil && !spec.Live {
		// Ente's content hash: base64 BLAKE2b-512 of the file.
		sum := blake2b.Sum512(spec.Content)
		meta["hash"] = base64.StdEncoding.EncodeToString(sum[:])
	}
	metaJSON, _ := json.Marshal(meta)
	encMeta, metaHeader := Stream(metaJSON, key)
	content, contentHeader := Stream(spec.Content, key)
	thumbPlain := spec.Thumb
	if thumbPlain == nil {
		thumbPlain = []byte("jpeg-" + spec.Name)
	}
	thumb, thumbHeader := Stream(thumbPlain, key)
	f := &file{
		File: ente.File{
			ID: id, OwnerID: c.Owner.ID, File: ente.FileAttributes{DecryptionHeader: b64(contentHeader)},
			Thumbnail: ente.FileAttributes{DecryptionHeader: b64(thumbHeader)},
			Metadata:  ente.FileAttributes{EncryptedData: b64(encMeta), DecryptionHeader: b64(metaHeader)},
		},
		content: content, thumb: thumb,
	}
	if spec.Pub != nil {
		f.PublicMagicMetadata = magic(spec.Pub, key)
	}
	if spec.Private != nil {
		f.MagicMetadata = magic(spec.Private, key)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addToLocked(c, f, key)
	return id
}

// fileKey returns the file key, decrypted from any collection holding it.
func (m *Museum) fileKey(id int64) ([]byte, *file) {
	for cid, files := range m.files {
		if f := files[id]; f != nil && !f.IsDeleted {
			c := m.collections[cid]
			var n [24]byte
			var k [32]byte
			nonce, _ := base64.StdEncoding.DecodeString(f.KeyDecryptionNonce)
			enc, _ := base64.StdEncoding.DecodeString(f.EncryptedKey)
			copy(n[:], nonce)
			copy(k[:], c.Key)
			key, ok := secretbox.Open(nil, enc, &n, &k)
			if ok {
				return key, f
			}
		}
	}
	return nil, nil
}

func (m *Museum) addToLocked(c *Collection, f *file, key []byte) {
	cp := *f
	cp.CollectionID = c.ID
	cp.EncryptedKey, cp.KeyDecryptionNonce = SecretBox(key, c.Key)
	cp.UpdationTime = m.tick()
	m.files[c.ID][f.ID] = &cp
	for viewer, vc := range c.byViewer {
		vc.UpdationTime = cp.UpdationTime
		c.byViewer[viewer] = vc
	}
}

// AddTo puts an existing file in another collection too.
func (m *Museum) AddTo(c *Collection, id int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, f := m.fileKey(id)
	if f == nil {
		panic("no such file")
	}
	m.addToLocked(c, f, key)
}

// Remove removes a file from a collection (a diff entry with isDeleted).
func (m *Museum) Remove(c *Collection, id int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[c.ID][id]
	f.IsDeleted, f.UpdationTime = true, m.tick()
	f.EncryptedKey, f.KeyDecryptionNonce = "", ""
	for viewer, vc := range c.byViewer {
		vc.UpdationTime = f.UpdationTime
		c.byViewer[viewer] = vc
	}
}

// Token is the session token museum issued to the account (empty if none).
func (m *Museum) Token(a *Account) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	for t, acc := range m.tokens {
		if acc == a && !m.loggedOut[t] {
			raw, _ := base64.URLEncoding.DecodeString(t)
			return raw
		}
	}
	return nil
}

// LoggedOut counts the tokens ended with /users/logout.
func (m *Museum) LoggedOut() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.loggedOut)
}

// RevokeAll ends every session (as a password change would).
func (m *Museum) RevokeAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for t := range m.tokens {
		m.loggedOut[t] = true
	}
}

// StorageCalls lists the storage requests ("path range").
func (m *Museum) StorageCalls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.storageCalls...)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *Museum) account(r *http.Request) *Account {
	t := r.Header.Get("X-Auth-Token")
	if m.loggedOut[t] {
		return nil
	}
	return m.tokens[t]
}

// visible says whether the account sees the file (in a collection it sees).
func (m *Museum) visible(a *Account, id int64) bool {
	for cid, files := range m.files {
		if f := files[id]; f != nil && !f.IsDeleted {
			if _, ok := m.collections[cid].byViewer[a.ID]; ok {
				return true
			}
		}
	}
	return false
}

func (m *Museum) serveMuseum(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var body map[string]string
	if r.Method == http.MethodPost && r.Body != nil {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
	}
	switch {
	case r.URL.Path == "/users/srp/attributes":
		a := m.accounts[r.URL.Query().Get("email")]
		if a == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"code": "USER_NOT_FOUND"})
			return
		}
		mem, ops := memLimit, opsLimit
		if a.MemLimit != 0 {
			mem, ops = a.MemLimit, a.OpsLimit
		}
		writeJSON(w, http.StatusOK, map[string]any{"attributes": map[string]any{
			"srpUserID": a.srpUserID, "srpSalt": a.srpSalt, "memLimit": mem, "opsLimit": ops,
			"kekSalt": a.kekSalt, "isEmailMFAEnabled": a.EmailMFA,
		}})
	case r.URL.Path == "/users/srp/create-session":
		var a *Account
		for _, acc := range m.accounts {
			if acc.srpUserID == body["srpUserID"] {
				a = acc
			}
		}
		A, err := base64.StdEncoding.DecodeString(body["srpA"])
		if a == nil || err != nil {
			writeJSON(w, http.StatusBadRequest, nil)
			return
		}
		s := srp.NewServer(srp.GetParams(4096), a.verifier, srp.GenKey())
		s.SetA(A)
		id := rand.Text()
		m.srpSessions[id] = srpSession{account: a, server: s}
		B := s.ComputeB()
		if a.BadB {
			B = srp.GetParams(4096).N.Bytes()
		}
		writeJSON(w, http.StatusOK, map[string]string{"sessionID": id, "srpB": b64(B)})
	case r.URL.Path == "/users/srp/verify-session":
		s, ok := m.srpSessions[body["sessionID"]]
		delete(m.srpSessions, body["sessionID"])
		M1, err := base64.StdEncoding.DecodeString(body["srpM1"])
		if !ok || err != nil {
			writeJSON(w, http.StatusBadRequest, nil)
			return
		}
		M2, err := s.server.CheckM1(M1)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"message": "wrong password"})
			return
		}
		a := s.account
		switch {
		case a.Passkey:
			writeJSON(w, http.StatusOK, map[string]any{"id": a.ID, "passkeySessionID": "pk", "srpM2": b64(M2)})
		case a.TOTP != "":
			id := rand.Text()
			m.twoFactor[id] = a
			writeJSON(w, http.StatusOK, map[string]any{"id": a.ID, "twoFactorSessionID": id, "srpM2": b64(M2)})
		default:
			out := m.authorization(a)
			out["srpM2"] = b64(M2)
			writeJSON(w, http.StatusOK, out)
		}
	case r.URL.Path == "/users/two-factor/verify":
		a := m.twoFactor[body["sessionID"]]
		if a == nil || body["code"] != a.TOTP {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"message": "wrong code"})
			return
		}
		delete(m.twoFactor, body["sessionID"])
		writeJSON(w, http.StatusOK, m.authorization(a))
	default:
		m.servePrivate(w, r)
	}
}

// authorization issues a new token (sealed to the account) with its keys.
func (m *Museum) authorization(a *Account) map[string]any {
	token := append([]byte("auth-token"), random(32)...)
	m.tokens[base64.URLEncoding.EncodeToString(token)] = a
	return map[string]any{
		"id": a.ID, "encryptedToken": b64(SealedBox(token, a.PublicKey)),
		"keyAttributes": map[string]any{
			"kekSalt": a.kekSalt, "encryptedKey": a.encKey, "keyDecryptionNonce": a.encKeyNonce, "publicKey": b64(a.PublicKey),
			"encryptedSecretKey": a.encSecret, "secretKeyDecryptionNonce": a.encSecretNonce, "memLimit": memLimit, "opsLimit": opsLimit,
		},
	}
}

func (m *Museum) servePrivate(w http.ResponseWriter, r *http.Request) {
	a := m.account(r)
	if a == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"message": "invalid token"})
		return
	}
	m.calls = append(m.calls, r.Method+" "+r.URL.Path)
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("sinceTime"), 10, 64)
	switch {
	case r.URL.Path == "/users/logout" && r.Method == http.MethodPost:
		m.loggedOut[r.Header.Get("X-Auth-Token")] = true
		writeJSON(w, http.StatusOK, map[string]string{})
	case r.URL.Path == "/collections/v2":
		out := []ente.Collection{}
		for _, c := range m.collections {
			if vc, ok := c.byViewer[a.ID]; ok && vc.UpdationTime > since {
				out = append(out, vc)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"collections": out})
	case r.URL.Path == "/collections/v2/diff":
		cid, _ := strconv.ParseInt(q.Get("collectionID"), 10, 64)
		c := m.collections[cid]
		if _, ok := c.byViewer[a.ID]; c == nil || !ok {
			writeJSON(w, http.StatusForbidden, nil)
			return
		}
		var out []ente.File
		for _, f := range m.files[cid] {
			if f.UpdationTime > since {
				out = append(out, f.File)
			}
		}
		// Oldest change first, a page at a time, like museum.
		for i := range out {
			for j := i + 1; j < len(out); j++ {
				if out[j].UpdationTime < out[i].UpdationTime {
					out[i], out[j] = out[j], out[i]
				}
			}
		}
		more := len(out) > m.PageSize
		out = out[:min(len(out), m.PageSize)]
		writeJSON(w, http.StatusOK, map[string]any{"diff": out, "hasMore": more})
	case strings.HasPrefix(r.URL.Path, "/files/preview/v2/"), strings.HasPrefix(r.URL.Path, "/files/download/v3/"):
		id, _ := strconv.ParseInt(r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:], 10, 64)
		if !m.visible(a, id) {
			writeJSON(w, http.StatusForbidden, nil)
			return
		}
		kind := "file"
		if strings.Contains(r.URL.Path, "preview") {
			kind = "thumb"
		}
		base := m.Storage.URL
		if m.StorageBase != "" {
			base = m.StorageBase
		}
		writeJSON(w, http.StatusOK, map[string]string{"url": fmt.Sprintf("%s/%s/%d?X-Amz-Signature=sekrit", base, kind, id)})
	default:
		if !m.serveWrites(w, r, a) {
			writeJSON(w, http.StatusNotFound, nil)
		}
	}
}

func (m *Museum) serveStorage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		m.serveUpload(w, r)
		return
	}
	m.mu.Lock()
	m.storageCalls = append(m.storageCalls, r.URL.Path+" "+r.Header.Get("Range"))
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	var data []byte
	if len(parts) == 2 {
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		if _, f := m.fileKey(id); f != nil {
			data = f.content
			if parts[0] == "thumb" {
				data = f.thumb
			}
		}
	}
	m.mu.Unlock()
	if data == nil {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}
