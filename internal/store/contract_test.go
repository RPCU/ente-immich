package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

// storeContract is what the server and the API rely on, checked against
// every Store.
func storeContract(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	k1 := NewKey()
	if err := s.Save(ctx, "sub-ana", "ana@example.com", secrets, k1, nil); err != nil {
		t.Fatal(err)
	}
	l, err := s.Get(ctx, "sub-ana")
	if err != nil || l == nil || l.Email != "ana@example.com" || !l.HasKey || l.Broken || l.Created.IsZero() {
		t.Fatalf("get after save: %+v, %v", l, err)
	}
	// Get gives no secrets; only the key unlocks them.
	if _, err := s.Unlock(l, NewKey()); err == nil {
		t.Error("unlocked with another key")
	}
	byKey, _ := s.ByKey(ctx, k1)
	if byKey == nil || byKey.Subject != "sub-ana" {
		t.Fatalf("by key: %+v", byKey)
	}
	got, err := s.Unlock(byKey, k1)
	if err != nil || got.UserID != 7 || !bytes.Equal(got.MasterKey, secrets.MasterKey) || string(got.Token) != "token" {
		t.Fatalf("unlock: %+v %v", got, err)
	}
	if l, _ := s.Get(ctx, "sub-nobody"); l != nil {
		t.Errorf("unknown subject: %+v", l)
	}
	if l, _ := s.ByKey(ctx, NewKey()); l != nil {
		t.Errorf("unknown key: %+v", l)
	}

	// Another person's key never finds Ana, nor opens her secrets.
	kb := NewKey()
	_ = s.Save(ctx, "sub-bob", "bob@example.com", secrets, kb, nil)
	if l, _ := s.ByKey(ctx, kb); l == nil || l.Subject != "sub-bob" {
		t.Fatalf("bob: %+v", l)
	}
	if _, err := s.Unlock(byKey, kb); err == nil {
		t.Error("bob's key opened ana's secrets")
	}

	// Activity for another key (a replaced one) doesn't count.
	_ = s.AddActivity(ctx, map[Of]Activity{OfKey("sub-ana", KeyHash(NewKey())): {LastUsed: time.Now(), Reads: 100}})
	// Activity adds up; the newest use names the app.
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	_ = s.AddActivity(ctx, map[Of]Activity{OfKey("sub-ana", KeyHash(k1)): {LastUsed: t0.Add(time.Hour), Via: "internet", App: "TREK", Reads: 3, Uploads: 1}})
	_ = s.AddActivity(ctx, map[Of]Activity{OfKey("sub-ana", KeyHash(k1)): {LastUsed: t0, Via: "inside RPCU", App: "Dawarich", Reads: 2, Edits: 4, Trashed: 1}})
	if l, _ := s.Get(ctx, "sub-ana"); l.Activity.Reads != 5 || l.Activity.Uploads != 1 || l.Activity.Edits != 4 || l.Activity.Trashed != 1 ||
		l.Activity.App != "TREK" || l.Activity.Via != "internet" || !l.Activity.LastUsed.Equal(t0.Add(time.Hour)) {
		t.Errorf("activity: %+v", l.Activity)
	}

	// Connecting again (new key) replaces the row: the old key stops,
	// counters start over.
	k2 := NewKey()
	if err := s.Save(ctx, "sub-ana", "ana@example.com", secrets, k2, nil); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ByKey(ctx, k1); l != nil {
		t.Error("old key still works")
	}
	l, _ = s.ByKey(ctx, k2)
	if l == nil || l.Activity.Reads != 0 || !l.Activity.LastUsed.IsZero() {
		t.Fatalf("new key: %+v", l)
	}
	if _, err := s.Unlock(l, k1); err == nil {
		t.Error("the old key opens the new row")
	}

	// A replaced key's failure doesn't break the new key's link.
	_ = s.MarkBroken(ctx, "sub-ana", KeyHash(k1))
	if l, _ := s.Get(ctx, "sub-ana"); l == nil || l.Broken || !bytes.Equal(l.KeyHash, KeyHash(k2)) || l.Effective().String() != "" {
		t.Errorf("broken by the old key: %+v", l)
	}
	// Permissions: made with, narrowed at once, never widened.
	k3 := NewKey()
	_ = s.Save(ctx, "sub-ana", "ana@example.com", secrets, k3, NewPerms(Upload, Change))
	l, _ = s.ByKey(ctx, k3)
	if l.Granted.String() != "change,upload" || l.Effective().String() != "change,upload" {
		t.Fatalf("granted %q perms %q", l.Granted.String(), l.Perms.String())
	}
	if _, err := s.Unlock(l, k3); err != nil {
		t.Errorf("unlock with the granted set: %v", err)
	}
	_ = s.Narrow(ctx, "sub-ana", KeyHash(k3), NewPerms(Upload))
	_ = s.Narrow(ctx, "sub-ana", KeyHash(k3), NewPerms(AllPerms...))
	if err := s.Narrow(ctx, "sub-ana", KeyHash(k2), NewPerms()); !errors.Is(err, ErrKeyChanged) {
		t.Errorf("narrowing a replaced key: %v", err)
	}
	if l, _ = s.ByKey(ctx, k3); l.Effective().String() != "upload" || l.Granted.String() != "change,upload" {
		t.Errorf("after narrowing: %q / %q", l.Effective().String(), l.Granted.String())
	}
	if _, err := s.Unlock(l, k3); err != nil {
		t.Errorf("narrowing broke the secrets: %v", err)
	}
	k2 = k3
	_ = s.MarkBroken(ctx, "sub-ana", KeyHash(k2))
	if l, _ := s.Get(ctx, "sub-ana"); l == nil || !l.Broken {
		t.Errorf("not marked broken: %+v", l)
	}

	// Disconnect removes everything, and only for that person.
	if err := s.Delete(ctx, "sub-ana"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Get(ctx, "sub-ana"); l != nil {
		t.Error("deleted link still there")
	}
	if l, _ := s.ByKey(ctx, k2); l != nil {
		t.Error("deleted link's key still works")
	}
	if l, _ := s.ByKey(ctx, kb); l == nil {
		t.Error("deleting ana removed bob")
	}

	// Expiry: bob's key, unused since it was made, is switched off; a
	// tombstone says so until it is forgotten.
	kc := NewKey()
	_ = s.Save(ctx, "sub-cy", "cy@example.com", secrets, kc, nil)
	_ = s.AddActivity(ctx, map[Of]Activity{OfKey("sub-cy", KeyHash(kc)): {LastUsed: time.Now().Add(time.Hour), Reads: 1}})
	gone, err := s.Expire(ctx, time.Now().Add(time.Minute), time.Now().Add(-time.Hour))
	if err != nil || !slices.Contains(gone, "sub-bob") || slices.Contains(gone, "sub-cy") {
		t.Fatalf("expire: %v %v", gone, err)
	}
	if l, _ := s.ByKey(ctx, kb); l != nil {
		t.Error("expired key still works")
	}
	if at, _ := s.ExpiredKey(ctx, kb); at == nil {
		t.Error("no tombstone for the key")
	}
	if at, _ := s.ExpiredFor(ctx, "sub-bob"); at == nil {
		t.Error("no tombstone for the person")
	}
	if at, _ := s.ExpiredKey(ctx, kc); at != nil {
		t.Error("a live key has a tombstone")
	}
	// Connecting again removes the note; tombstones are forgotten with
	// the link and after 180 days.
	_ = s.Save(ctx, "sub-bob", "bob@example.com", secrets, NewKey(), nil)
	if at, _ := s.ExpiredFor(ctx, "sub-bob"); at != nil {
		t.Error("note shown while connected")
	}
	if at, _ := s.ExpiredKey(ctx, kb); at != nil {
		t.Error("tombstone kept after connecting again")
	}
	_ = s.Delete(ctx, "sub-bob")
	if at, _ := s.ExpiredFor(ctx, "sub-bob"); at != nil {
		t.Error("the old note is back after Disconnect")
	}
	// Switched off, then Disconnect: no tombstone is left.
	kd := NewKey()
	_ = s.Save(ctx, "sub-dee", "dee@example.com", secrets, kd, nil)
	_, _ = s.Expire(ctx, time.Now().Add(time.Minute), time.Now().Add(-time.Hour))
	_ = s.Delete(ctx, "sub-dee")
	if at, _ := s.ExpiredKey(ctx, kd); at != nil {
		t.Error("Delete kept the tombstone")
	}
	_ = s.Save(ctx, "sub-old", "o@example.com", secrets, kd, nil)
	_, _ = s.Expire(ctx, time.Now().Add(time.Minute), time.Now().Add(-time.Hour))
	_, _ = s.Expire(ctx, time.Now().Add(-24*time.Hour), time.Now().Add(time.Hour))
	if at, _ := s.ExpiredKey(ctx, kd); at != nil {
		t.Error("tombstone not forgotten after 180 days")
	}
	_ = s.Delete(ctx, "sub-bob")
	_ = s.Delete(ctx, "sub-cy")
}

func TestMemoryStoreContract(t *testing.T) { storeContract(t, NewMemory()) }

// TestPostgresStoreContract runs against a real database when
// ENTE_IMMICH_TEST_DATABASE_URL names one (an empty, throwaway database).
func TestPostgresStoreContract(t *testing.T) {
	dsn := os.Getenv("ENTE_IMMICH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ENTE_IMMICH_TEST_DATABASE_URL not set")
	}
	z, err := NewSealer(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := Open(ctx, dsn, z)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Opening again (a restart) must not fail on the existing tables.
	again, err := Open(ctx, dsn, z)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	again.Close()
	var public, schemaCreate bool
	if err := p.pool.QueryRow(ctx, `SELECT has_database_privilege('public', current_database(), 'CONNECT'),
  has_schema_privilege('public', 'public', 'CREATE')`).Scan(&public, &schemaCreate); err != nil {
		t.Fatal(err)
	}
	if public || schemaCreate {
		t.Errorf("PUBLIC can still connect (%v) or create in schema public (%v)", public, schemaCreate)
	}
	storeContract(t, p)

	// The stored row is useless without the key: nothing readable, and the
	// seal key alone doesn't open it.
	var sealed, salt, keyHash []byte
	k := NewKey()
	_ = p.Save(ctx, "sub-raw", "raw@example.com", secrets, k, nil)
	if err := p.pool.QueryRow(ctx, `SELECT sealed, salt, key_hash FROM links WHERE subject = 'sub-raw'`).Scan(&sealed, &salt, &keyHash); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("token")) || bytes.Contains(sealed, secrets.MasterKey) || bytes.Contains(keyHash, []byte(k)) {
		t.Error("a secret or the key is readable in the database")
	}
	inner, err := open(z.key, "sub-raw", sealed)
	if err != nil || bytes.Contains(inner, []byte("token")) {
		t.Errorf("seal key alone: %v", err)
	}
	if _, err := z.unlock("sub-raw", NewKey(), nil, sealed, salt); err == nil {
		t.Error("opened with a wrong key")
	}
	// A database writer can narrow, never widen: a widened current set is
	// cut to the granted one; a changed granted set makes Unlock fail.
	if _, err := p.pool.Exec(ctx, `UPDATE links SET perms = 'change,trash,upload' WHERE subject = 'sub-raw'`); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ByKey(ctx, k); l == nil || l.Effective().String() != "" {
		t.Errorf("widened perms column: %+v", l)
	} else if _, err := p.Unlock(l, k); err != nil {
		t.Errorf("unlock: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `UPDATE links SET granted = 'trash' WHERE subject = 'sub-raw'`); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ByKey(ctx, k); l == nil {
		t.Error("row gone")
	} else if _, err := p.Unlock(l, k); err == nil {
		t.Error("unlocked with a changed granted set")
	}
	// Without the seal key, perms can't be changed at all: not widened
	// (above: see only, flagged), and a narrowing not undone.
	if l, _ := p.ByKey(ctx, k); l == nil || !l.PermsTampered {
		t.Errorf("tampered perms not flagged: %+v", l)
	}
	_ = p.Save(ctx, "sub-raw", "raw@example.com", secrets, k, NewPerms(AllPerms...))
	if l, _ := p.ByKey(ctx, k); l == nil || l.PermsTampered || l.Effective().String() != "change,trash,upload" {
		t.Errorf("fresh row: %+v", l)
	}
	_ = p.Narrow(ctx, "sub-raw", KeyHash(k), NewPerms(Upload))
	if l, _ := p.ByKey(ctx, k); l == nil || l.PermsTampered || l.Effective().String() != "upload" {
		t.Errorf("narrowed row: %+v", l)
	}
	if _, err := p.pool.Exec(ctx, `UPDATE links SET perms = granted WHERE subject = 'sub-raw'`); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ByKey(ctx, k); l == nil || l.Effective().String() != "" || !l.PermsTampered {
		t.Errorf("narrowing undone by SQL: %+v", l)
	}
	if _, err := p.pool.Exec(ctx, `UPDATE links SET perms_mac = NULL WHERE subject = 'sub-raw'`); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ByKey(ctx, k); l == nil || l.Effective().String() != "" {
		t.Errorf("missing MAC: %+v", l)
	}
	// An older row (no granted set) asks to reconnect.
	if _, err := p.pool.Exec(ctx, `UPDATE links SET granted = NULL WHERE subject = 'sub-raw'`); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ByKey(ctx, k); l == nil || !l.Broken || l.Effective().String() != "" {
		t.Errorf("row without granted: %+v", l)
	}
	_ = p.Save(ctx, "sub-raw", "raw@example.com", secrets, k, nil)
	// An old-format row (no salt) asks to reconnect.
	if _, err := p.pool.Exec(ctx, `UPDATE links SET salt = NULL WHERE subject = 'sub-raw'`); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ByKey(ctx, k); l == nil || !l.Broken {
		t.Errorf("old row: %+v", l)
	} else if _, err := p.Unlock(l, k); err == nil {
		t.Error("old row unlocked")
	}
	_ = p.Delete(ctx, "sub-raw")
	_, _ = p.pool.Exec(ctx, `DELETE FROM tombstones`)
}
