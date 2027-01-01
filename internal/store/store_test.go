package store

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
)

var secrets = ente.Secrets{UserID: 7, Token: []byte("token"), MasterKey: bytes.Repeat([]byte{1}, 32), SecretKey: []byte("sk"), PublicKey: []byte("pk")}

// Only the seal key and the API key together open a person's secrets, and
// only for that person.
func TestLockNeedsBothKeys(t *testing.T) {
	z, err := NewSealer(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key := NewKey()
	sealed, salt, err := z.lock("sub-ana", key, nil, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("token")) || bytes.Contains(sealed, secrets.MasterKey) {
		t.Error("the blob holds a secret in clear")
	}
	got, err := z.unlock("sub-ana", key, nil, sealed, salt)
	if err != nil || got.UserID != 7 || string(got.Token) != "token" || !bytes.Equal(got.MasterKey, secrets.MasterKey) {
		t.Fatalf("%+v %v", got, err)
	}
	// The seal key alone: the outer layer opens, the inner doesn't.
	inner, err := open(z.key, "sub-ana", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(inner, []byte("token")) || bytes.Contains(inner, secrets.MasterKey) {
		t.Error("the seal key alone reveals a secret")
	}
	for name, try := range map[string]func() error{
		"wrong key":     func() error { _, err := z.unlock("sub-ana", NewKey(), nil, sealed, salt); return err },
		"other subject": func() error { _, err := z.unlock("sub-bo", key, nil, sealed, salt); return err },
		"other salt":    func() error { _, err := z.unlock("sub-ana", key, nil, sealed, bytes.Repeat([]byte{1}, 32)); return err },
		"no salt":       func() error { _, err := z.unlock("sub-ana", key, nil, sealed, nil); return err },
		"not a key":     func() error { _, err := z.unlock("sub-ana", "hunter2", nil, sealed, salt); return err },
		"other seal key": func() error {
			o, _ := NewSealer(bytes.Repeat([]byte{8}, 32))
			_, err := o.unlock("sub-ana", key, nil, sealed, salt)
			return err
		},
	} {
		if err := try(); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	again, salt2, _ := z.lock("sub-ana", key, nil, secrets)
	if bytes.Equal(sealed, again) || bytes.Equal(salt, salt2) {
		t.Error("nonce or salt not random")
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

func TestActivityAdd(t *testing.T) {
	t1, t2 := time.Unix(100, 0), time.Unix(200, 0)
	a := Activity{LastUsed: t2, Via: "internet", App: "TREK", Reads: 1}
	a = a.Add(Activity{LastUsed: t1, Via: "inside RPCU", App: "Dawarich", Reads: 2, Trashed: 1})
	if a.App != "TREK" || a.Reads != 3 || a.Trashed != 1 || !a.LastUsed.Equal(t2) {
		t.Errorf("%+v", a)
	}
}

func TestPerms(t *testing.T) {
	p := ParsePerms("trash,bogus,upload,,upload")
	if p.String() != "trash,upload" || !p.Has(Upload) || p.Has(Change) || !p.Has("") {
		t.Errorf("%q", p.String())
	}
	if NewPerms().String() != "" || ParsePerms("").String() != "" {
		t.Error("see only")
	}
	all := NewPerms(AllPerms...)
	if all.String() != "change,trash,upload" || p.And(NewPerms(Upload, Change)).String() != "upload" ||
		!p.Within(all) || all.Within(p) || !NewPerms().Within(p) {
		t.Error("set operations")
	}
}

// The granted set is bound to the secrets: opening with another set fails.
func TestGrantedPermsBoundToSecrets(t *testing.T) {
	z, _ := NewSealer(bytes.Repeat([]byte{9}, 32))
	key := NewKey()
	up := NewPerms(Upload)
	sealed, salt, err := z.lock("sub-ana", key, up, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.unlock("sub-ana", key, NewPerms(Upload), sealed, salt); err != nil {
		t.Errorf("same set: %v", err)
	}
	for _, other := range []Perms{nil, NewPerms(AllPerms...), NewPerms(Upload, Trash)} {
		if _, err := z.unlock("sub-ana", key, other, sealed, salt); err == nil {
			t.Errorf("opened with %q", other.String())
		}
	}
}
