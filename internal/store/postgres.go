package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/RPCU/ente-immich/internal/ente"
)

// Postgres is the real store.
type Postgres struct {
	pool   *pgxpool.Pool
	sealer *Sealer
}

// migrations run at every start; each changes nothing the second time.
var migrations = []string{
	`CREATE TABLE IF NOT EXISTS links (
  subject    text PRIMARY KEY,
  email      text NOT NULL,
  sealed     bytea NOT NULL,
  key_hash   bytea UNIQUE,
  broken     boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
)`,
	// v2: the inner layer's salt (NULL: an old row, which must reconnect).
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS salt bytea`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS last_used_at timestamptz`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS last_used_via text NOT NULL DEFAULT ''`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS last_app text NOT NULL DEFAULT ''`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS reads bigint NOT NULL DEFAULT 0`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS uploads bigint NOT NULL DEFAULT 0`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS edits bigint NOT NULL DEFAULT 0`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS trashed bigint NOT NULL DEFAULT 0`,
	// v3: the permissions the key was made with (bound to the secrets; NULL:
	// an older row, which must reconnect) and its current, narrower ones.
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS granted text`,
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS perms text NOT NULL DEFAULT ''`,
	// v4: HMAC of perms (seal-key derived): perms can't be changed outside.
	`ALTER TABLE links ADD COLUMN IF NOT EXISTS perms_mac bytea`,
	// Keys switched off after 90 days unused, kept 180 days for a clear
	// message (no secrets: the link and its locked keys are gone).
	`CREATE TABLE IF NOT EXISTS tombstones (
  key_hash   bytea PRIMARY KEY,
  subject    text NOT NULL,
  expired_at timestamptz NOT NULL
)`,
	`CREATE INDEX IF NOT EXISTS tombstones_subject ON tombstones (subject)`,
	// Keep other roles of the cluster out of the bridge's database.
	`DO $$ BEGIN EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()); END $$`,
	`REVOKE ALL ON SCHEMA public FROM PUBLIC`,
}

// Open connects and migrates. The DSN goes to pgx as it is: sslmode,
// sslrootcert and the rest are pgx's own (e.g.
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
	for _, stmt := range migrations {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			pool.Close()
			return nil, err
		}
	}
	return &Postgres{pool: pool, sealer: sealer}, nil
}

// Close closes the pool.
func (p *Postgres) Close() { p.pool.Close() }

const columns = `subject, email, sealed, salt, broken, key_hash, created_at,
  last_used_at, last_used_via, last_app, reads, uploads, edits, trashed, granted, perms, perms_mac`

func (p *Postgres) scan(row pgx.Row) (*Link, error) {
	var l Link
	var last *time.Time
	var granted *string
	var perms string
	var mac []byte
	a := &l.Activity
	err := row.Scan(&l.Subject, &l.Email, &l.sealed, &l.salt, &l.Broken, &l.KeyHash, &l.Created,
		&last, &a.Via, &a.App, &a.Reads, &a.Uploads, &a.Edits, &a.Trashed, &granted, &perms, &mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if last != nil {
		a.LastUsed = *last
	}
	l.HasKey = l.KeyHash != nil
	l.Perms = ParsePerms(perms)
	p.sealer.checkPerms(&l, mac)
	if granted != nil {
		l.Granted = ParsePerms(*granted)
	}
	if l.salt == nil || granted == nil {
		l.Broken, l.Granted = true, Perms{} // an older row: connect again
	}
	return &l, nil
}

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

// Unlock implements Store.
func (p *Postgres) Unlock(l *Link, apiKey string) (ente.Secrets, error) {
	return p.sealer.unlock(l.Subject, apiKey, l.Granted, l.sealed, l.salt)
}

// Save implements Store: a new row (salt, key, counters), whatever was
// there.
func (p *Postgres) Save(ctx context.Context, subject, email string, s ente.Secrets, apiKey string, granted Perms) error {
	sealed, salt, err := p.sealer.lock(subject, apiKey, granted, s)
	if err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM tombstones WHERE subject = $1`, subject); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
INSERT INTO links (subject, email, sealed, salt, key_hash, granted, perms, perms_mac) VALUES ($1, $2, $3, $4, $5, $6, $6, $7)
ON CONFLICT (subject) DO UPDATE SET email = $2, sealed = $3, salt = $4, key_hash = $5, granted = $6, perms = $6, perms_mac = $7, broken = false,
  created_at = now(), updated_at = now(), last_used_at = NULL, last_used_via = '', last_app = '',
  reads = 0, uploads = 0, edits = 0, trashed = 0`,
		subject, email, sealed, salt, KeyHash(apiKey), granted.String(), p.sealer.permsMAC(subject, KeyHash(apiKey), granted))
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Narrow implements Store.
func (p *Postgres) Narrow(ctx context.Context, subject string, keyHash []byte, perms Perms) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var current string
	var mac []byte
	err = tx.QueryRow(ctx, `SELECT perms, perms_mac FROM links WHERE subject = $1 AND key_hash = $2 FOR UPDATE`, subject, keyHash).
		Scan(&current, &mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrKeyChanged
	}
	if err != nil {
		return err
	}
	l := Link{Subject: subject, KeyHash: keyHash, Perms: ParsePerms(current)}
	p.sealer.checkPerms(&l, mac) // a tampered set narrows to see only
	next := perms.And(l.Perms)
	if _, err := tx.Exec(ctx, `UPDATE links SET perms = $3, perms_mac = $4, updated_at = now() WHERE subject = $1 AND key_hash = $2`,
		subject, keyHash, next.String(), p.sealer.permsMAC(subject, keyHash, next)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// MarkBroken records that museum refused the person's token.
func (p *Postgres) MarkBroken(ctx context.Context, subject string, keyHash []byte) error {
	_, err := p.pool.Exec(ctx, `UPDATE links SET broken = true, updated_at = now() WHERE subject = $1 AND key_hash = $2`, subject, keyHash)
	return err
}

// Delete removes everything about the person (tombstones included).
func (p *Postgres) Delete(ctx context.Context, subject string) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range []string{`DELETE FROM links WHERE subject = $1`, `DELETE FROM tombstones WHERE subject = $1`} {
		if _, err := tx.Exec(ctx, stmt, subject); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// AddActivity implements Store, in one transaction.
func (p *Postgres) AddActivity(ctx context.Context, by map[Of]Activity) error {
	if len(by) == 0 {
		return nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for of, a := range by {
		var last *time.Time
		if !a.LastUsed.IsZero() {
			last = &a.LastUsed
		}
		_, err := tx.Exec(ctx, `
UPDATE links SET reads = reads + $2, uploads = uploads + $3, edits = edits + $4, trashed = trashed + $5,
  last_used_via = CASE WHEN $6::timestamptz > coalesce(last_used_at, '-infinity') THEN $7 ELSE last_used_via END,
  last_app      = CASE WHEN $6::timestamptz > coalesce(last_used_at, '-infinity') THEN $8 ELSE last_app END,
  last_used_at  = greatest(last_used_at, $6::timestamptz)
WHERE subject = $1 AND key_hash = $9`, of.Subject, a.Reads, a.Uploads, a.Edits, a.Trashed, last, a.Via, a.App, []byte(of.KeyHash))
		if err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Expire implements Store.
func (p *Postgres) Expire(ctx context.Context, unusedSince, forgetBefore time.Time) ([]string, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `
DELETE FROM links WHERE coalesce(last_used_at, created_at) < $1
RETURNING subject, key_hash`, unusedSince)
	if err != nil {
		return nil, err
	}
	type gone struct {
		subject string
		hash    []byte
	}
	var all []gone
	for rows.Next() {
		var g gone
		if err := rows.Scan(&g.subject, &g.hash); err != nil {
			return nil, err
		}
		all = append(all, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	subjects := make([]string, 0, len(all))
	for _, g := range all {
		subjects = append(subjects, g.subject)
		if g.hash == nil {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tombstones (key_hash, subject, expired_at) VALUES ($1, $2, now())
ON CONFLICT (key_hash) DO NOTHING`, g.hash, g.subject); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM tombstones WHERE expired_at < $1`, forgetBefore); err != nil {
		return nil, err
	}
	return subjects, tx.Commit(ctx)
}

// ExpiredKey implements Store.
func (p *Postgres) ExpiredKey(ctx context.Context, apiKey string) (*time.Time, error) {
	if !ValidKey(apiKey) {
		return nil, nil
	}
	return p.when(p.pool.QueryRow(ctx, `SELECT expired_at FROM tombstones WHERE key_hash = $1`, KeyHash(apiKey)))
}

// ExpiredFor implements Store: only while the person has no link.
func (p *Postgres) ExpiredFor(ctx context.Context, subject string) (*time.Time, error) {
	return p.when(p.pool.QueryRow(ctx, `SELECT max(expired_at) FROM tombstones
WHERE subject = $1 AND NOT EXISTS (SELECT 1 FROM links WHERE subject = $1)`, subject))
}

func (p *Postgres) when(row pgx.Row) (*time.Time, error) {
	var t *time.Time
	err := row.Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return t, err
}
