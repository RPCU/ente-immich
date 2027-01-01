// Package store keeps the links between RPCU accounts (Zitadel subjects) and
// Ente accounts in the bridge's own database. The Ente secrets are sealed
// (XChaCha20-Poly1305, bound to the subject) with ENTE_IMMICH_SEAL_KEY; API
// keys are kept only as SHA-256 hashes.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/RPCU/ente-immich/internal/ente"
)

// Link is one person's link.
type Link struct {
	Subject string
	Email   string
	Secrets ente.Secrets
	// Broken is set when museum refused the token: the person must relink.
	Broken bool
	// HasKey says an API key exists (it is never readable again).
	HasKey bool
	// Created is when the person linked.
	Created time.Time
}

// Store is where links live. *Postgres is the real one.
type Store interface {
	Get(ctx context.Context, subject string) (*Link, error)
	ByKey(ctx context.Context, apiKey string) (*Link, error)
	Save(ctx context.Context, subject, email string, s ente.Secrets, apiKey string) error
	// Relink replaces the secrets of an existing link and keeps its key.
	Relink(ctx context.Context, subject, email string, s ente.Secrets) error
	SetKey(ctx context.Context, subject, apiKey string) error
	MarkBroken(ctx context.Context, subject string) error
	Delete(ctx context.Context, subject string) error
}

// keyPrefix marks the bridge's API keys, so a leaked one is recognisable.
const keyPrefix = "rpcu_imm_"

// NewKey makes an API key: 32 random bytes.
func NewKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return keyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// KeyHash is how an API key is stored and looked up. The keys are random
// 256-bit values, so a plain SHA-256 is enough.
func KeyHash(apiKey string) []byte {
	h := sha256.Sum256([]byte(apiKey))
	return h[:]
}

// ValidKey says an API key has the bridge's shape (checked before any lookup).
func ValidKey(apiKey string) bool {
	rest, ok := strings.CutPrefix(apiKey, keyPrefix)
	b, err := base64.RawURLEncoding.DecodeString(rest)
	return ok && err == nil && len(b) == 32
}

// Sealer encrypts and decrypts the stored Ente secrets.
type Sealer struct{ key []byte }

// NewSealer takes the 32-byte ENTE_IMMICH_SEAL_KEY.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("the seal key must be 32 bytes")
	}
	return &Sealer{key: key}, nil
}

// Seal encrypts s for subject: the blob only opens for the same subject.
func (z *Sealer) Seal(subject string, s ente.Secrets) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(z.key)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, []byte(subject)), nil
}

// Open decrypts what Seal made for subject.
func (z *Sealer) Open(subject string, blob []byte) (ente.Secrets, error) {
	var s ente.Secrets
	aead, err := chacha20poly1305.NewX(z.key)
	if err != nil {
		return s, err
	}
	if len(blob) < aead.NonceSize()+aead.Overhead() {
		return s, errors.New("sealed secrets are too short")
	}
	plain, err := aead.Open(nil, blob[:aead.NonceSize()], blob[aead.NonceSize():], []byte(subject))
	if err != nil {
		return s, errors.New("sealed secrets don't open (wrong seal key?)")
	}
	return s, json.Unmarshal(plain, &s)
}

// Postgres is the real store.
type Postgres struct {
	pool   *pgxpool.Pool
	sealer *Sealer
}

const schema = `
CREATE TABLE IF NOT EXISTS links (
  subject    text PRIMARY KEY,
  email      text NOT NULL,
  sealed     bytea NOT NULL,
  key_hash   bytea UNIQUE,
  broken     boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
)`

// lockDown keeps other roles of the cluster out of the bridge's database
// (the owner runs it at every start; it changes nothing the second time).
const lockDown = `DO $$ BEGIN EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()); END $$`

// Open connects and creates the table if needed. The DSN goes to pgx as it
// is: sslmode, sslrootcert and the rest are pgx's own (e.g.
// sslmode=verify-full&sslrootcert=/etc/ente-postgres-ca/ca.crt).
func Open(ctx context.Context, dsn string, sealer *Sealer) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	for _, stmt := range []string{schema, lockDown, `REVOKE ALL ON SCHEMA public FROM PUBLIC`} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			pool.Close()
			return nil, err
		}
	}
	return &Postgres{pool: pool, sealer: sealer}, nil
}

// Close closes the pool.
func (p *Postgres) Close() { p.pool.Close() }

func (p *Postgres) scan(row pgx.Row) (*Link, error) {
	var l Link
	var sealed []byte
	err := row.Scan(&l.Subject, &l.Email, &sealed, &l.Broken, &l.HasKey, &l.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if l.Secrets, err = p.sealer.Open(l.Subject, sealed); err != nil {
		return nil, err
	}
	return &l, nil
}

const columns = `subject, email, sealed, broken, key_hash IS NOT NULL, created_at`

// Get returns the person's link, or nil.
func (p *Postgres) Get(ctx context.Context, subject string) (*Link, error) {
	return p.scan(p.pool.QueryRow(ctx, `SELECT `+columns+` FROM links WHERE subject = $1`, subject))
}

// ByKey returns the link an API key belongs to, or nil.
func (p *Postgres) ByKey(ctx context.Context, apiKey string) (*Link, error) {
	if !ValidKey(apiKey) {
		return nil, nil
	}
	return p.scan(p.pool.QueryRow(ctx, `SELECT `+columns+` FROM links WHERE key_hash = $1`, KeyHash(apiKey)))
}

// Save links (or relinks) the person, with a new API key.
func (p *Postgres) Save(ctx context.Context, subject, email string, s ente.Secrets, apiKey string) error {
	sealed, err := p.sealer.Seal(subject, s)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `
INSERT INTO links (subject, email, sealed, key_hash) VALUES ($1, $2, $3, $4)
ON CONFLICT (subject) DO UPDATE SET email = $2, sealed = $3, key_hash = $4, broken = false, created_at = now(), updated_at = now()`,
		subject, email, sealed, KeyHash(apiKey))
	return err
}

// Relink replaces the person's Ente secrets, keeping the API key.
func (p *Postgres) Relink(ctx context.Context, subject, email string, s ente.Secrets) error {
	sealed, err := p.sealer.Seal(subject, s)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `UPDATE links SET email = $2, sealed = $3, broken = false, updated_at = now() WHERE subject = $1`, subject, email, sealed)
	return err
}

// SetKey replaces the person's API key (the old one stops working).
func (p *Postgres) SetKey(ctx context.Context, subject, apiKey string) error {
	_, err := p.pool.Exec(ctx, `UPDATE links SET key_hash = $2, updated_at = now() WHERE subject = $1`, subject, KeyHash(apiKey))
	return err
}

// MarkBroken records that museum refused the person's token.
func (p *Postgres) MarkBroken(ctx context.Context, subject string) error {
	_, err := p.pool.Exec(ctx, `UPDATE links SET broken = true, updated_at = now() WHERE subject = $1`, subject)
	return err
}

// Delete removes everything about the person.
func (p *Postgres) Delete(ctx context.Context, subject string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM links WHERE subject = $1`, subject)
	return err
}
