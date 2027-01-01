package immich

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/activity"
	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/library"
	"github.com/RPCU/ente-immich/internal/store"
)

// The secrets open only with the key: a wrong key with a valid shape
// never reaches them, and once opened they stay in memory for the next
// requests until dropped.
func TestKeyUnlocksSecrets(t *testing.T) {
	f := setup(t)
	if f.api.libs.Peek("sub-ana") != nil {
		t.Fatal("secrets opened before any request")
	}
	if res, _ := f.do(t, "GET", "/api/users/me", store.NewKey(), nil); res.StatusCode != 401 {
		t.Errorf("unknown key: %d", res.StatusCode)
	}
	if res, body := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	lib := f.api.libs.Peek("sub-ana")
	if lib == nil {
		t.Fatal("library not kept")
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 200 || f.api.libs.Peek("sub-ana") != lib {
		t.Error("the second request opened the secrets again")
	}
	// Dropped (an idle hour, Disconnect): the next request opens them again.
	f.api.libs.Forget("sub-ana")
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 200 || f.api.libs.Peek("sub-ana") == nil {
		t.Error("not reopened with the key")
	}
}

// Each successful request counts once, by kind, with where it came from
// and the app's short name; failures don't count.
func TestActivityCounted(t *testing.T) {
	f := setup(t)
	f.do(t, "GET", "/api/users/me", f.keyAna, nil, "User-Agent", "Dawarich/0.25 (+https://dawarich.app)")
	f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]any{}, "User-Agent", "Dawarich/0.25")
	f.do(t, "PUT", "/api/assets", f.keyAna, map[string]any{"ids": []string{AssetID(f.ids["a"])}, "isFavorite": false})
	f.do(t, "DELETE", "/api/assets", f.keyAna, map[string]any{"ids": []string{AssetID(f.ids["a"])}})
	f.do(t, "GET", "/api/assets/"+AssetID(f.ids["bo-own"]), f.keyAna, nil) // 400/404: not counted
	f.clock = f.clock.Add(time.Minute)
	f.do(t, "GET", "/api/albums", f.keyAna, nil, "User-Agent", "TREK/1.0", "X-Forwarded-For", "203.0.113.9")
	a := f.act.Pending("sub-ana", store.KeyHash(f.keyAna))
	if a.Reads != 3 || a.Edits != 1 || a.Trashed != 1 || a.Uploads != 0 {
		t.Errorf("counts: %+v", a)
	}
	if a.App != "TREK" || a.Via != activity.Internet || !a.LastUsed.Equal(f.clock) {
		t.Errorf("last use: %+v", a)
	}
	if b := f.act.Pending("sub-bo", store.KeyHash(f.keyBo)); b.Reads != 0 {
		t.Errorf("bo counted: %+v", b)
	}
	f.do(t, "GET", "/api/users/me", f.keyAna, nil)
	if a := f.act.Pending("sub-ana", store.KeyHash(f.keyAna)); a.Via != activity.Inside {
		t.Errorf("no X-Forwarded-For: %q", a.Via)
	}
}

// A key switched off after 90 days says so, with where to reconnect; a key
// never known stays "Invalid API key".
func TestExpiredKeyMessage(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.store.Now = func() time.Time { return day(20).Add(91 * 24 * time.Hour) }
	gone, err := f.store.Expire(ctx, day(20).Add(24*time.Hour), day(1))
	if err != nil || len(gone) != 2 {
		t.Fatalf("%v %v", gone, err)
	}
	res, body := f.do(t, "GET", "/api/users/me", f.keyAna, nil)
	if res.StatusCode != 401 || !strings.Contains(string(body),
		"This key was switched off after 90 days without use: reconnect at https://photos-code.example/apps") {
		t.Errorf("%d %s", res.StatusCode, body)
	}
	if _, body := f.do(t, "GET", "/api/users/me", store.NewKey(), nil); !strings.Contains(string(body), `"Invalid API key"`) {
		t.Errorf("unknown key: %s", body)
	}
}

// A library dropped during a request (Disconnect, New key) answers 503
// "try again" and never marks the link broken, even when museum refuses
// its token.
func TestDroppedLibraryIsNotABrokenLink(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	lib := f.api.libs.Use("sub-ana")
	link, _ := f.store.Get(ctx, "sub-ana")
	f.api.libs.Forget("sub-ana")
	for _, err := range []error{library.ErrWiped, ente.ErrUnauthorized} {
		w := httptest.NewRecorder()
		f.api.failure(ctx, w, caller{link: link, lib: lib}, err)
		if w.Code != 503 {
			t.Errorf("%v: %d %s", err, w.Code, w.Body)
		}
	}
	f.api.libs.Release("sub-ana", lib)
	if l, _ := f.store.Get(ctx, "sub-ana"); l.Broken {
		t.Error("link marked broken")
	}
}
