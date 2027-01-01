package store

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/RPCU/ente-immich/internal/ente"
)

var secrets = ente.Secrets{UserID: 7, Token: []byte("token"), MasterKey: bytes.Repeat([]byte{1}, 32), SecretKey: []byte("sk"), PublicKey: []byte("pk")}

func TestSealerRoundTripBoundToTheSubject(t *testing.T) {
	z, err := NewSealer(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := z.Seal("sub-ana", secrets)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("token")) {
		t.Error("the blob holds the token in clear")
	}
	got, err := z.Open("sub-ana", blob)
	if err != nil || got.UserID != 7 || string(got.Token) != "token" || !bytes.Equal(got.MasterKey, secrets.MasterKey) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := z.Open("sub-bo", blob); err == nil {
		t.Error("ana's blob opened as bo's")
	}
	other, _ := NewSealer(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open("sub-ana", blob); err == nil {
		t.Error("opened with another seal key")
	}
	again, _ := z.Seal("sub-ana", secrets)
	if bytes.Equal(blob, again) {
		t.Error("the nonce is not random")
	}
	if _, err := NewSealer([]byte("short")); err == nil {
		t.Error("accepted a short seal key")
	}
}

func TestKeys(t *testing.T) {
	k := NewKey()
	if !strings.HasPrefix(k, "rpcu_imm_") || !ValidKey(k) || NewKey() == k {
		t.Errorf("key %q", k)
	}
	for _, bad := range []string{"", "rpcu_imm_", "eim_" + k[9:], k + "x", strings.ToUpper(k)} {
		if ValidKey(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	if len(KeyHash(k)) != 32 || bytes.Equal(KeyHash(k), KeyHash(NewKey())) {
		t.Error("hash")
	}
}

func TestMemoryStoreKeys(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	k1 := NewKey()
	_ = m.Save(ctx, "sub-ana", "ana@example.com", secrets, k1)
	if l, _ := m.ByKey(ctx, k1); l == nil || l.Subject != "sub-ana" || !l.HasKey {
		t.Fatalf("%+v", l)
	}
	k2 := NewKey()
	_ = m.SetKey(ctx, "sub-ana", k2)
	if l, _ := m.ByKey(ctx, k1); l != nil {
		t.Error("the old key still works")
	}
	_ = m.Delete(ctx, "sub-ana")
	if l, _ := m.ByKey(ctx, k2); l != nil {
		t.Error("a deleted link's key still works")
	}
}
