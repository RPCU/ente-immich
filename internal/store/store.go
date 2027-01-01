// Package store keeps the links between RPCU accounts (Zitadel subjects) and
// Ente accounts in the bridge's own database.
//
// A person's Ente secrets (session token and keys) are locked twice:
// inside, with a key derived from their API key (HKDF-SHA256 over the key's
// 32 random bytes and a per-row salt), so only a request carrying the API key
// can open them; outside, with ENTE_IMMICH_SEAL_KEY. Both layers are
// XChaCha20-Poly1305 bound to the subject. The database alone, the database
// with the seal key, or the API key alone open nothing. API keys are looked
// up by SHA-256 (see KeyHash).
package store

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/RPCU/ente-immich/internal/ente"
)

// Link is one person's link, without its secrets: Unlock opens them with the
// API key.
type Link struct {
	Subject string
	Email   string
	// Broken is set when museum refused the token, or the row can't be
	// unlocked (an old format): the person must connect again.
	Broken bool
	// HasKey says an API key exists (it is never readable again);
	// KeyHash is its SHA-256.
	HasKey  bool
	KeyHash []byte
	// Created is when the person connected (and the key was made).
	Created  time.Time
	Activity Activity
	// Granted are the permissions the key was made with (bound to the
	// locked secrets: Unlock fails if they were changed); Perms what it may
	// do now, which can only be narrower (Effective).
	Granted, Perms Perms
	// PermsTampered says perms didn't match its MAC (changed outside the
	// bridge): Perms is then empty, i.e. see only.
	PermsTampered bool

	sealed, salt []byte
}

// Effective is what the key may do: the current set, never beyond what it
// was made with (a database writer can narrow it, not widen it).
func (l *Link) Effective() Perms { return l.Perms.And(l.Granted) }

// Activity is how a link's key was used since it was made.
type Activity struct {
	LastUsed time.Time
	// Via is "inside RPCU" or "internet"; App the last app's name.
	Via, App                       string
	Reads, Uploads, Edits, Trashed int64
}

// Of names one key of a link: activity counts for that key only (a
// replaced key's late request doesn't count for the new one).
type Of struct {
	Subject string
	KeyHash string
}

// OfKey names the key with this hash of the subject's link.
func OfKey(subject string, keyHash []byte) Of { return Of{Subject: subject, KeyHash: string(keyHash)} }

// Add merges newer activity d into a.
func (a Activity) Add(d Activity) Activity {
	if d.LastUsed.After(a.LastUsed) {
		a.LastUsed, a.Via, a.App = d.LastUsed, d.Via, d.App
	}
	a.Reads += d.Reads
	a.Uploads += d.Uploads
	a.Edits += d.Edits
	a.Trashed += d.Trashed
	return a
}

// Store is where links live. *Postgres is the real one.
type Store interface {
	Get(ctx context.Context, subject string) (*Link, error)
	ByKey(ctx context.Context, apiKey string) (*Link, error)
	// Unlock opens a link's Ente secrets with its API key, checking that
	// l.Granted is what they were locked with.
	Unlock(l *Link, apiKey string) (ente.Secrets, error)
	// Save links the person with a new API key with these permissions,
	// replacing any link they had.
	Save(ctx context.Context, subject, email string, s ente.Secrets, apiKey string, granted Perms) error
	// Narrow takes permissions away from the link of the key with this
	// hash (the new set is intersected with the current one: never wider).
	// ErrKeyChanged if the link has another key (or none) by now.
	Narrow(ctx context.Context, subject string, keyHash []byte, perms Perms) error
	// MarkBroken marks the link broken if it still has this key (a request
	// of a replaced key must not break the new one).
	MarkBroken(ctx context.Context, subject string, keyHash []byte) error
	Delete(ctx context.Context, subject string) error
	// AddActivity adds activity to links, if they still have that key.
	AddActivity(ctx context.Context, by map[Of]Activity) error
	// Expire deletes the links unused since unusedSince, keeping a tombstone
	// of each key, and forgets tombstones older than forgetBefore. It
	// returns the subjects of the deleted links.
	Expire(ctx context.Context, unusedSince, forgetBefore time.Time) ([]string, error)
	// ExpiredKey says when this key was switched off (nil: it wasn't).
	ExpiredKey(ctx context.Context, apiKey string) (*time.Time, error)
	// ExpiredFor says when the person's last key was switched off, if it
	// was and they haven't connected since.
	ExpiredFor(ctx context.Context, subject string) (*time.Time, error)
}

// ErrKeyChanged means the link's key changed (New key, Disconnect) meanwhile.
var ErrKeyChanged = errors.New("the key changed")

// ErrLocked means the secrets don't open with this key.
var ErrLocked = errors.New("the secrets don't open with this key")

// keyPrefix marks the bridge's API keys, so a leaked one is recognisable.
const keyPrefix = "rpcu_imm_"

// NewKey makes an API key: 32 random bytes.
func NewKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return keyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// KeyHash is how an API key is stored and looked up. The keys are 256-bit
// random values, so a plain SHA-256 can't be brute-forced, and it reveals
// nothing useful about the HKDF key derived from the same bytes: SHA-256 of
// the whole key string and HKDF-SHA256 (with a per-row salt and its own
// info) are independent functions of a secret nobody can guess.
func KeyHash(apiKey string) []byte {
	h := sha256.Sum256([]byte(apiKey))
	return h[:]
}

// keyBytes returns the random part of an API key.
func keyBytes(apiKey string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(apiKey, keyPrefix)
	b, err := base64.RawURLEncoding.DecodeString(rest)
	return b, ok && err == nil && len(b) == 32
}

// ValidKey says an API key has the bridge's shape (checked before any lookup).
func ValidKey(apiKey string) bool {
	_, ok := keyBytes(apiKey)
	return ok
}

const (
	hkdfInfo = "ente-immich secrets v2"
	// innerAAD binds the inner layer to the subject and the granted
	// permissions: changing either in the database makes Unlock fail.
	aadSep   = "\x00perms="
	saltSize = 32
)

// Sealer is the outer layer: ENTE_IMMICH_SEAL_KEY. It also authenticates
// the current permissions (permsMAC), with a key derived from the seal key.
type Sealer struct{ key, macKey []byte }

// NewSealer takes the 32-byte ENTE_IMMICH_SEAL_KEY.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("the seal key must be 32 bytes")
	}
	macKey, err := hkdf.Key(sha256.New, key, nil, "ente-immich perms mac v1", 32)
	if err != nil {
		return nil, err
	}
	return &Sealer{key: key, macKey: macKey}, nil
}

// permsMAC authenticates a link's current permissions, so a database writer
// without the seal key can't change them (not even back to a wider set the
// person narrowed).
func (z *Sealer) permsMAC(subject string, keyHash []byte, perms Perms) []byte {
	m := hmac.New(sha256.New, z.macKey)
	m.Write([]byte(subject))
	m.Write([]byte{0})
	m.Write(keyHash)
	m.Write([]byte{0})
	m.Write([]byte(perms.String()))
	return m.Sum(nil)
}

// checkPerms sets l.Perms to see only when its MAC is missing or wrong.
func (z *Sealer) checkPerms(l *Link, mac []byte) {
	if !hmac.Equal(mac, z.permsMAC(l.Subject, l.KeyHash, l.Perms)) {
		l.Perms, l.PermsTampered = Perms{}, true
	}
}

// seal and open are XChaCha20-Poly1305 with a random nonce in front and the
// subject as associated data: a blob only opens for the same subject.
func seal(key []byte, subject string, plain []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, []byte(subject)), nil
}

func open(key []byte, subject string, blob []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrLocked
	}
	plain, err := aead.Open(nil, blob[:aead.NonceSize()], blob[aead.NonceSize():], []byte(subject))
	if err != nil {
		return nil, ErrLocked
	}
	return plain, nil
}

// innerKey derives the inner layer's key from the API key and the row's salt.
func innerKey(apiKey string, salt []byte) ([]byte, error) {
	ikm, ok := keyBytes(apiKey)
	if !ok || len(salt) != saltSize {
		return nil, ErrLocked
	}
	defer wipe(ikm)
	return hkdf.Key(sha256.New, ikm, salt, hkdfInfo, chacha20poly1305.KeySize)
}

func innerAAD(subject string, granted Perms) string { return subject + aadSep + granted.String() }

// lock encrypts s with the API key (inside, bound to the subject and the
// granted permissions) and the seal key (outside), with a new salt.
func (z *Sealer) lock(subject, apiKey string, granted Perms, s ente.Secrets) (sealed, salt []byte, err error) {
	salt = make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	k, err := innerKey(apiKey, salt)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(k)
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(plain)
	inner, err := seal(k, innerAAD(subject, granted), plain)
	if err != nil {
		return nil, nil, err
	}
	sealed, err = seal(z.key, subject, inner)
	return sealed, salt, err
}

// unlock opens what lock made. Both the seal key and the API key are needed.
func (z *Sealer) unlock(subject, apiKey string, granted Perms, sealed, salt []byte) (ente.Secrets, error) {
	var s ente.Secrets
	inner, err := open(z.key, subject, sealed)
	if err != nil {
		return s, err
	}
	k, err := innerKey(apiKey, salt)
	if err != nil {
		return s, err
	}
	defer wipe(k)
	plain, err := open(k, innerAAD(subject, granted), inner)
	if err != nil {
		return s, err
	}
	defer wipe(plain)
	if err := json.Unmarshal(plain, &s); err != nil {
		return s, ErrLocked
	}
	return s, nil
}

// wipe zeroes b (best effort: Go may have copied it, see the README).
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
