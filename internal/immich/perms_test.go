package immich

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/RPCU/ente-immich/internal/store"
)

// Every authenticated route has a permission, and every permission entry a
// route.
func TestEveryRouteHasAPermission(t *testing.T) {
	f := setup(t)
	routes := f.api.routes()
	for pattern := range routes {
		if _, ok := routePerms[pattern]; !ok {
			t.Errorf("%s has no permission", pattern)
		}
	}
	for pattern := range routePerms {
		if _, ok := routes[pattern]; !ok {
			t.Errorf("permission for unknown route %s", pattern)
		}
	}
}

// relink gives ana a new key with these permissions.
func (f *fixture) relink(t *testing.T, perms store.Perms) {
	t.Helper()
	c := f.m.Client()
	s, _, err := c.Login(context.Background(), "ana@example.com", "pw")
	if err != nil {
		t.Fatal(err)
	}
	f.keyAna = store.NewKey()
	if err := f.store.Save(context.Background(), "sub-ana", "ana@example.com", s, f.keyAna, perms); err != nil {
		t.Fatal(err)
	}
	f.api.libs.Forget("sub-ana")
}

type gated struct {
	method, path, perm string
	body               any
}

func (f *fixture) gates() []gated {
	a, album := AssetID(f.ids["a"]), AlbumID(f.albums["Camera"])
	ids := map[string]any{"ids": []string{a}}
	return []gated{
		{"POST", "/api/assets/bulk-upload-check", "asset.upload", map[string]any{"assets": []any{}}},
		{"POST", "/api/assets/exist", "asset.upload", map[string]any{"deviceAssetIds": []string{}, "deviceId": "x"}},
		{"PUT", "/api/assets/" + a, "asset.update", map[string]any{"isFavorite": true}},
		{"PUT", "/api/assets", "asset.update", map[string]any{"ids": []string{a}, "isFavorite": true}},
		{"POST", "/api/albums", "album.create", map[string]any{"albumName": "x"}},
		{"PATCH", "/api/albums/" + album, "album.update", map[string]any{"albumName": "y"}},
		{"DELETE", "/api/albums/" + album, "album.delete", nil},
		{"PUT", "/api/albums/" + album + "/assets", "albumAsset.create", ids},
		{"DELETE", "/api/albums/" + album + "/assets", "albumAsset.delete", ids},
		{"DELETE", "/api/assets", "asset.delete", ids},
	}
}

// A see-only key is refused every write with Immich's 403, before its
// secrets are opened or museum is called; reads work.
func TestSeeOnlyKeyIsRefusedWrites(t *testing.T) {
	f := setup(t)
	f.relink(t, nil)
	calls := len(f.m.Calls())
	for _, g := range f.gates() {
		res, body := f.do(t, g.method, g.path, f.keyAna, g.body)
		var got map[string]any
		_ = json.Unmarshal(body, &got)
		if res.StatusCode != 403 || got["message"] != "Missing required permission: "+g.perm || got["error"] != "Forbidden" || got["statusCode"] != 403.0 {
			t.Errorf("%s %s: %d %s", g.method, g.path, res.StatusCode, body)
		}
	}
	// Upload: refused before the body is read.
	if res, body := f.do(t, "POST", "/api/assets", f.keyAna, map[string]any{}); res.StatusCode != 403 || !strings.Contains(string(body), "asset.upload") {
		t.Errorf("upload: %d %s", res.StatusCode, body)
	}
	if f.api.libs.Peek("sub-ana") != nil {
		t.Error("the secrets were opened for refused requests")
	}
	if len(f.m.Calls()) != calls {
		t.Errorf("museum called: %v", f.m.Calls()[calls:])
	}
	if res, _ := f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]any{}); res.StatusCode != 200 {
		t.Errorf("read: %d", res.StatusCode)
	}
}

// Each permission opens its own routes only.
func TestEachPermissionOpensItsRoutes(t *testing.T) {
	for _, perm := range store.AllPerms {
		t.Run(string(perm), func(t *testing.T) {
			f := setup(t)
			f.relink(t, store.NewPerms(perm))
			for _, g := range f.gates() {
				var want store.Perm
				for _, n := range routePerms {
					if n.immich == g.perm {
						want = n.perm
					}
				}
				res, _ := f.do(t, g.method, g.path, f.keyAna, g.body)
				if refused := res.StatusCode == 403; refused == (want == perm) {
					t.Errorf("%s %s: %d", g.method, g.path, res.StatusCode)
				}
			}
		})
	}
}

// Taking a permission away applies at the next request, even with the
// library in memory.
func TestNarrowingAppliesAtOnce(t *testing.T) {
	f := setup(t)
	fav := map[string]any{"ids": []string{AssetID(f.ids["a"])}, "isFavorite": true}
	if res, _ := f.do(t, "PUT", "/api/assets", f.keyAna, fav); res.StatusCode != 204 {
		t.Fatalf("change allowed: %d", res.StatusCode)
	}
	_ = f.store.Narrow(context.Background(), "sub-ana", store.KeyHash(f.keyAna), store.NewPerms(store.Upload))
	if res, _ := f.do(t, "PUT", "/api/assets", f.keyAna, fav); res.StatusCode != 403 {
		t.Errorf("after narrowing: %d", res.StatusCode)
	}
}

// Without the seal key, a database writer can't change a key's permissions
// at all (a bad MAC means see only); with it, a widened current set is
// still cut to what the key was made with, and a changed granted set makes
// the secrets refuse to open.
func TestPermissionTampering(t *testing.T) {
	f := setup(t)
	f.relink(t, nil)
	all := store.NewPerms(store.AllPerms...)
	del := map[string]any{"ids": []string{AssetID(f.ids["a"])}}
	f.store.Tamper("sub-ana", all, all, false)
	if res, _ := f.do(t, "DELETE", "/api/assets", f.keyAna, del); res.StatusCode != 403 || !strings.Contains(f.logs.String(), "MAC") {
		t.Errorf("columns widened without the seal key: %d", res.StatusCode)
	}
	f.store.Tamper("sub-ana", store.Perms{}, all, true)
	if res, _ := f.do(t, "DELETE", "/api/assets", f.keyAna, del); res.StatusCode != 403 {
		t.Errorf("widened current set: %d", res.StatusCode)
	}
	f.store.Tamper("sub-ana", all, all, true)
	if res, body := f.do(t, "DELETE", "/api/assets", f.keyAna, del); res.StatusCode != 401 || f.m.Trashed(f.ids["a"]) {
		t.Errorf("widened granted set: %d %s", res.StatusCode, body)
	}
	// With the library already in memory (opened see-only), widening both
	// columns with the seal key still doesn't pass: the verified grant is
	// kept with it.
	f.relink(t, nil)
	f.do(t, "GET", "/api/users/me", f.keyAna, nil)
	f.store.Tamper("sub-ana", all, all, true)
	if res, _ := f.do(t, "DELETE", "/api/assets", f.keyAna, del); res.StatusCode != 403 || f.m.Trashed(f.ids["a"]) {
		t.Errorf("widened with a cached library: %d", res.StatusCode)
	}
	// A narrowing can't be undone without the seal key.
	f.relink(t, all)
	_ = f.store.Narrow(context.Background(), "sub-ana", store.KeyHash(f.keyAna), store.NewPerms(store.Upload))
	f.store.Tamper("sub-ana", all, all, false)
	fav := map[string]any{"ids": []string{AssetID(f.ids["a"])}, "isFavorite": true}
	if res, _ := f.do(t, "PUT", "/api/assets", f.keyAna, fav); res.StatusCode != 403 {
		t.Errorf("narrowing undone: %d", res.StatusCode)
	}
}

// Errors have Immich 2.0's shape, with a correlation id.
func TestErrorBodiesLikeImmich(t *testing.T) {
	f := setup(t)
	f.relink(t, nil)
	for _, tc := range []struct {
		status            int
		method, path, key string
	}{
		{403, "DELETE", "/api/assets", f.keyAna},
		{401, "GET", "/api/users/me", store.NewKey()},
		{404, "GET", "/api/assets/" + AssetID(999999), f.keyAna},
	} {
		res, body := f.do(t, tc.method, tc.path, tc.key, map[string]any{"ids": []string{}})
		var got map[string]any
		_ = json.Unmarshal(body, &got)
		id, _ := got["correlationId"].(string)
		if res.StatusCode != tc.status || got["statusCode"] != float64(tc.status) || got["message"] == "" || got["error"] == "" ||
			!regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, res.StatusCode, body)
		}
	}
	_, a := f.do(t, "DELETE", "/api/assets", f.keyAna, nil)
	_, b := f.do(t, "DELETE", "/api/assets", f.keyAna, nil)
	if string(a) == string(b) {
		t.Error("correlation ids repeat")
	}
	if _, body := f.do(t, "GET", "/api/users/me", f.keyAna, nil); strings.Contains(string(body), "correlationId") {
		t.Error("a 2xx answer has a correlation id")
	}
}

func TestAPIKeyMe(t *testing.T) {
	f := setup(t)
	f.relink(t, store.NewPerms(store.Upload))
	res, body := f.do(t, "GET", "/api/api-keys/me", f.keyAna, nil)
	var k struct {
		ID, Name, CreatedAt, UpdatedAt string
		Permissions                    []string
	}
	if err := json.Unmarshal(body, &k); err != nil || res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(k.ID) || k.Name != "RPCU bridge" ||
		k.CreatedAt == "" ||
		k.UpdatedAt == "" {
		t.Errorf("%+v", k)
	}
	if !slices.Contains(k.Permissions, "asset.upload") || !slices.Contains(k.Permissions, "asset.read") || slices.Contains(k.Permissions, "asset.delete") ||
		slices.Contains(k.Permissions, "asset.update") {
		t.Errorf("permissions: %v", k.Permissions)
	}
	if strings.Contains(string(body), f.keyAna) {
		t.Error("the key is in the answer")
	}
}
