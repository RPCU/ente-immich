package store

import (
	"bytes"
	"context"
	"os"
	"testing"
)

// storeContract is what the server relies on, checked against every Store.
func storeContract(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	k1 := NewKey()
	if err := s.Save(ctx, "sub-ana", "ana@example.com", secrets, k1); err != nil {
		t.Fatal(err)
	}
	l, err := s.Get(ctx, "sub-ana")
	if err != nil || l == nil || l.Email != "ana@example.com" || !l.HasKey || l.Broken ||
		l.Secrets.UserID != 7 || !bytes.Equal(l.Secrets.MasterKey, secrets.MasterKey) || string(l.Secrets.Token) != "token" {
		t.Fatalf("get after save: %+v, %v", l, err)
	}
	if l, _ := s.ByKey(ctx, k1); l == nil || l.Subject != "sub-ana" {
		t.Fatalf("by key: %+v", l)
	}
	if l, _ := s.Get(ctx, "sub-nobody"); l != nil {
		t.Errorf("unknown subject: %+v", l)
	}
	if l, _ := s.ByKey(ctx, NewKey()); l != nil {
		t.Errorf("unknown key: %+v", l)
	}

	// Another person's key never finds Ana.
	kb := NewKey()
	_ = s.Save(ctx, "sub-bob", "bob@example.com", secrets, kb)
	if l, _ := s.ByKey(ctx, kb); l == nil || l.Subject != "sub-bob" {
		t.Fatalf("bob: %+v", l)
	}

	// New key: the old one stops at once.
	k2 := NewKey()
	if err := s.SetKey(ctx, "sub-ana", k2); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ByKey(ctx, k1); l != nil {
		t.Error("old key still works")
	}
	if l, _ := s.ByKey(ctx, k2); l == nil || l.Subject != "sub-ana" {
		t.Error("new key doesn't work")
	}

	// Broken, then relinked: the key is kept and the link works again.
	_ = s.MarkBroken(ctx, "sub-ana")
	if l, _ := s.Get(ctx, "sub-ana"); l == nil || !l.Broken {
		t.Errorf("not marked broken: %+v", l)
	}
	fresh := secrets
	fresh.Token = []byte("token2")
	if err := s.Relink(ctx, "sub-ana", "ana@example.com", fresh); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ByKey(ctx, k2); l == nil || l.Broken || string(l.Secrets.Token) != "token2" {
		t.Errorf("after relink: %+v", l)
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
	// Opening again (a restart) must not fail on the existing table.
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

	// The stored row never holds a readable secret or the key itself.
	var sealed, keyHash []byte
	k := NewKey()
	_ = p.Save(ctx, "sub-raw", "raw@example.com", secrets, k)
	if err := p.pool.QueryRow(ctx, `SELECT sealed, key_hash FROM links WHERE subject = 'sub-raw'`).Scan(&sealed, &keyHash); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("token")) || bytes.Contains(sealed, secrets.MasterKey) || bytes.Contains(keyHash, []byte(k)) {
		t.Error("a secret or the key is readable in the database")
	}
	_ = p.Delete(ctx, "sub-raw")
	_ = p.Delete(ctx, "sub-bob")
}
