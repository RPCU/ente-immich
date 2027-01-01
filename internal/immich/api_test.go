package immich

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/fakemuseum"
	"github.com/RPCU/ente-immich/internal/library"
	"github.com/RPCU/ente-immich/internal/store"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

func ptr[T any](v T) *T { return &v }

func day(d int) time.Time { return time.Date(2024, 5, d, 12, 0, 0, 0, time.UTC) }

type fixture struct {
	m      *fakemuseum.Museum
	api    *API
	srv    *httptest.Server
	store  *store.Memory
	logs   *bytes.Buffer
	keyAna string
	keyBo  string
	ids    map[string]int64
	albums map[string]int64
}

// setup links ana (camera roll, archived album, hidden collection,
// favorites, an album bo shares with her) and bo.
func setup(t *testing.T) *fixture {
	t.Helper()
	m := fakemuseum.New()
	t.Cleanup(m.Close)
	f := &fixture{m: m, store: store.NewMemory(), logs: &bytes.Buffer{}, ids: map[string]int64{}, albums: map[string]int64{}}
	f.store.Now = func() time.Time { return day(20) }
	ana := m.AddAccount("ana@example.com", "pw")
	bo := m.AddAccount("bo@example.com", "pw")
	camera := m.AddCollection(ana, "Camera", fakemuseum.CollectionOptions{})
	archived := m.AddCollection(ana, "Old", fakemuseum.CollectionOptions{Archived: true})
	hidden := m.AddCollection(ana, ".hidden", fakemuseum.CollectionOptions{Hidden: true})
	favorites := m.AddCollection(ana, "Favorites", fakemuseum.CollectionOptions{Type: ente.TypeFavorites})
	trip := m.AddCollection(bo, "Trip", fakemuseum.CollectionOptions{})
	m.Share(trip, ana)
	f.albums["Camera"], f.albums["Trip"], f.albums["hidden"] = camera.ID, trip.ID, hidden.ID
	f.ids["a"] = m.AddFile(camera, fakemuseum.FileSpec{
		Name: "a.jpg", Taken: day(1), Lat: ptr(48.8566), Lng: ptr(2.3522),
		Pub: map[string]any{"w": 4000, "h": 3000, "caption": "Paris", "dateTime": "2024-05-01T14:00:00"},
	})
	f.ids["b"] = m.AddFile(camera, fakemuseum.FileSpec{Name: "b.mov", Taken: day(3), Video: true, Content: []byte("0123456789movie")})
	f.ids["c"] = m.AddFile(archived, fakemuseum.FileSpec{Name: "c.jpg", Taken: day(2)})
	f.ids["h"] = m.AddFile(hidden, fakemuseum.FileSpec{Name: "h.jpg", Taken: day(4)})
	f.ids["bo"] = m.AddFile(trip, fakemuseum.FileSpec{Name: "bo.jpg", Taken: time.Date(2024, 6, 1, 8, 0, 0, 0, time.UTC), Lat: ptr(35.6), Lng: ptr(139.7)})
	f.ids["bo-own"] = m.AddFile(m.AddCollection(bo, "Bo's camera", fakemuseum.CollectionOptions{}), fakemuseum.FileSpec{Name: "secret.jpg", Taken: day(7)})
	m.AddTo(favorites, f.ids["a"])

	c := m.Client()
	libs := library.NewRegistry(c)
	for email, key := range map[string]*string{"ana@example.com": &f.keyAna, "bo@example.com": &f.keyBo} {
		s, _, err := c.Login(context.Background(), email, "pw")
		if err != nil {
			t.Fatal(err)
		}
		*key = store.NewKey()
		if err := f.store.Save(context.Background(), "sub-"+email, email, s, *key); err != nil {
			t.Fatal(err)
		}
	}
	// No timestamps: their digits could look like a coordinate.
	noTime := func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}
	f.api = New(slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{ReplaceAttr: noTime})), f.store, libs)
	f.srv = httptest.NewServer(f.api.Handler())
	t.Cleanup(f.srv.Close)
	return f
}

// do sends a request with ana's key (key "" for none) and returns the answer.
func (f *fixture) do(t *testing.T, method, path, key string, body any, header ...string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, f.srv.URL+path, r)
	if key != "" {
		req.Header.Set("x-api-key", key)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, b
}

// golden compares a JSON answer with testdata/name.json (-update rewrites).
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	var v any
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatalf("%s: not JSON: %s", name, got)
	}
	pretty, _ := json.MarshalIndent(v, "", "  ")
	pretty = append(pretty, '\n')
	path := filepath.Join("testdata", name+".json")
	if *update {
		if err := os.WriteFile(path, pretty, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/immich -update)", err)
	}
	if !bytes.Equal(pretty, want) {
		t.Errorf("%s changed:\n%s\nwant:\n%s", name, pretty, want)
	}
}

func TestAuth(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct {
		name, path, key string
		header          []string
		want            int
	}{
		{"no key", "/api/users/me", "", nil, 401},
		{"wrong key", "/api/users/me", "rpcu_imm_nope", nil, 401},
		{"right key", "/api/users/me", f.keyAna, nil, 200},
		{"header name in any case", "/api/users/me", "", []string{"X-API-KEY", f.keyAna}, 200},
		{"?key=", "/api/users/me?key=" + f.keyAna, "", nil, 200},
		{"?apiKey=", "/api/users/me?apiKey=" + f.keyAna, "", nil, 200},
		{"public ping", "/api/server/ping", "", nil, 200},
	} {
		res, body := f.do(t, "GET", tc.path, tc.key, nil, tc.header...)
		if res.StatusCode != tc.want {
			t.Errorf("%s: %d %s", tc.name, res.StatusCode, body)
		}
		if tc.want == 401 && !strings.Contains(string(body), `"message"`) {
			t.Errorf("%s: no JSON message: %s", tc.name, body)
		}
	}
}

func TestFailedAuthIsRateLimited(t *testing.T) {
	f := setup(t)
	for i := 0; i < failedAuthLimit; i++ {
		if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", "203.0.113.9"); res.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil, "X-Forwarded-For", "203.0.113.9"); res.StatusCode != 429 {
		t.Errorf("after %d failures: %d", failedAuthLimit, res.StatusCode)
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil, "X-Forwarded-For", "198.51.100.1"); res.StatusCode != 200 {
		t.Errorf("another client: %d", res.StatusCode)
	}
}

// A client can't dodge the limit by sending its own X-Forwarded-For: only the
// entry the gateway appends (the last one) counts.
func TestSpoofedForwardedForDoesNotEscapeTheLimit(t *testing.T) {
	f := setup(t)
	for i := 0; i < failedAuthLimit; i++ {
		spoof := fmt.Sprintf("10.0.0.%d, 203.0.113.9", i)
		if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", spoof); res.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil, "X-Forwarded-For", "10.9.9.9, 203.0.113.9"); res.StatusCode != 429 {
		t.Errorf("spoofed first entries escaped the limit: %d", res.StatusCode)
	}
}

func TestRequestsPerKeyAreCapped(t *testing.T) {
	f := setup(t)
	f.api.requests = newLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, res.StatusCode)
		}
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 429 {
		t.Errorf("over the cap: %d", res.StatusCode)
	}
}

func TestWritesAreRefused(t *testing.T) {
	f := setup(t)
	a := AssetID(f.ids["a"])
	for _, r := range [][2]string{
		{"PUT", "/api/assets/" + a},
		{"POST", "/api/assets"},
		{"DELETE", "/api/assets"},
		{"PATCH", "/api/albums/x"},
		{"PUT", "/api/albums/x/assets"},
		{"POST", "/api/albums"},
	} {
		res, body := f.do(t, r[0], r[1], f.keyAna, map[string]any{})
		if res.StatusCode != 403 || !strings.Contains(string(body), "read-only bridge") {
			t.Errorf("%s %s: %d %s", r[0], r[1], res.StatusCode, body)
		}
	}
}

func TestOnlyTheAPIIsServed(t *testing.T) {
	f := setup(t)
	for _, p := range []string{"/", "/login", "/callback", "/static/app.css", "/link"} {
		if res, _ := f.do(t, "GET", p, f.keyAna, nil); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	if res, _ := f.do(t, "GET", "/healthz", "", nil); res.StatusCode != 200 {
		t.Errorf("healthz: %d", res.StatusCode)
	}
}

func TestOtherPeoplesPhotosAreNotFound(t *testing.T) {
	f := setup(t)
	// bo asks for ana's photo, and for an album of ana's.
	for _, p := range []string{
		"/api/assets/" + AssetID(f.ids["a"]), "/api/assets/" + AssetID(f.ids["a"]) + "/thumbnail",
		"/api/assets/" + AssetID(f.ids["a"]) + "/original", "/api/assets/" + AssetID(f.ids["b"]) + "/video/playback",
		"/api/albums/" + AlbumID(f.albums["Camera"]),
	} {
		res, body := f.do(t, "GET", p, f.keyBo, nil)
		if res.StatusCode != 404 || strings.Contains(string(body), "a.jpg") {
			t.Errorf("bo GET %s: %d %s", p, res.StatusCode, body)
		}
	}
	// ana can't reach bo's own photos or her own hidden ones either.
	for _, p := range []string{
		"/api/assets/" + AssetID(f.ids["bo-own"]), "/api/assets/" + AssetID(f.ids["h"]) + "/thumbnail",
		"/api/albums/" + AlbumID(f.albums["hidden"]),
	} {
		if res, _ := f.do(t, "GET", p, f.keyAna, nil); res.StatusCode != 404 {
			t.Errorf("ana GET %s: %d", p, res.StatusCode)
		}
	}
	_, body := f.do(t, "POST", "/api/search/metadata", f.keyBo, map[string]any{"albumIds": []string{AlbumID(f.albums["Camera"])}})
	if strings.Contains(string(body), "a.jpg") {
		t.Error("bo found ana's album through search")
	}
}

func TestMedia(t *testing.T) {
	f := setup(t)
	res, body := f.do(t, "GET", "/api/assets/"+AssetID(f.ids["a"])+"/thumbnail?size=preview", f.keyAna, nil)
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/jpeg" || string(body) != "jpeg-a.jpg" ||
		!strings.HasPrefix(res.Header.Get("Cache-Control"), "private") {
		t.Errorf("thumbnail: %d %s %q", res.StatusCode, res.Header, body)
	}
	res, body = f.do(t, "GET", "/api/assets/"+AssetID(f.ids["b"])+"/video/playback", f.keyAna, nil, "Range", "bytes=4-9")
	if res.StatusCode != 206 || string(body) != "456789" || res.Header.Get("Content-Range") != "bytes 4-9/15" ||
		res.Header.Get("Content-Type") != "video/quicktime" {
		t.Errorf("range: %d %q %s", res.StatusCode, body, res.Header)
	}
	res, body = f.do(t, "GET", "/api/assets/"+AssetID(f.ids["b"])+"/original", f.keyAna, nil)
	if res.StatusCode != 200 || string(body) != "0123456789movie" || !strings.HasPrefix(res.Header.Get("Content-Disposition"), "attachment") {
		t.Errorf("original: %d %q %s", res.StatusCode, body, res.Header)
	}
	if res, _ := f.do(t, "GET", "/api/assets/"+AssetID(f.ids["a"])+"/video/playback", f.keyAna, nil); res.StatusCode != 404 {
		t.Errorf("playback of an image: %d", res.StatusCode)
	}
}

func TestBrokenLinkAsksToReconnect(t *testing.T) {
	f := setup(t)
	f.m.RevokeAll()
	res, body := f.do(t, "GET", "/api/users/me", f.keyAna, nil)
	if res.StatusCode != 401 || !strings.Contains(string(body), "connect your Ente account again") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	link, _ := f.store.Get(context.Background(), "sub-ana@example.com")
	if !link.Broken {
		t.Error("link not marked broken")
	}
}

func TestLogsHoldNoSecrets(t *testing.T) {
	f := setup(t)
	f.do(t, "POST", "/api/search/metadata?key="+f.keyAna, "", map[string]any{"withExif": true})
	f.do(t, "GET", "/api/assets/"+AssetID(f.ids["a"])+"?apiKey="+f.keyAna, "", nil)
	f.do(t, "GET", "/api/users/me", "rpcu_imm_wrongkeywrongkey", nil)
	logs := f.logs.String()
	if !strings.Contains(logs, `"route":"POST /api/search/metadata"`) {
		t.Fatalf("no request log: %s", logs)
	}
	link, _ := f.store.Get(context.Background(), "sub-ana@example.com")
	for _, secret := range []string{f.keyAna, "rpcu_imm_", "wrongkey", base64.URLEncoding.EncodeToString(link.Secrets.Token), "a.jpg", "48.85", "2.35", "Paris", "?"} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs contain %q: %s", secret, logs)
		}
	}
}

func TestBodyAndPageLimits(t *testing.T) {
	f := setup(t)
	res, _ := f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]string{"originalFileName": strings.Repeat("x", maxBody)})
	if res.StatusCode != 400 {
		t.Errorf("oversized body: %d", res.StatusCode)
	}
	if pageSize(5000, 250) != MaxPageSize || pageSize(0, 250) != 250 || pageSize(10, 250) != 10 {
		t.Error("page size not capped")
	}
}

func TestSearchPaging(t *testing.T) {
	f := setup(t)
	var page struct {
		Assets struct {
			Items    []Asset `json:"items"`
			NextPage *string `json:"nextPage"`
			Count    int     `json:"count"`
		} `json:"assets"`
	}
	_, body := f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]any{"size": 2, "page": 1, "order": "asc"})
	_ = json.Unmarshal(body, &page)
	if page.Assets.Count != 2 || page.Assets.NextPage == nil || *page.Assets.NextPage != "2" || page.Assets.Items[0].OriginalFileName != "a.jpg" {
		t.Fatalf("page 1: %s", body)
	}
	_, body = f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]any{"size": 2, "page": "2", "order": "asc"})
	page.Assets.NextPage = nil
	_ = json.Unmarshal(body, &page)
	if page.Assets.Count != 1 || page.Assets.NextPage != nil || page.Assets.Items[0].OriginalFileName != "b.mov" {
		t.Fatalf("page 2: %s", body)
	}
	for _, bad := range []map[string]any{{"page": 0}, {"page": "x"}, {"takenAfter": "yesterday"}} {
		if res, _ := f.do(t, "POST", "/api/search/metadata", f.keyAna, bad); res.StatusCode != 400 {
			t.Errorf("%v: %d", bad, res.StatusCode)
		}
	}
	_, body = f.do(t, "POST", "/api/search/random", f.keyAna, map[string]any{"size": 10})
	var random []Asset
	if err := json.Unmarshal(body, &random); err != nil || len(random) != 2 {
		t.Errorf("random (not archived by default): %s", body)
	}
}

func TestIDs(t *testing.T) {
	if AssetID(1234) != "00000000-0000-4000-8000-0000000004d2" {
		t.Error(AssetID(1234))
	}
	for s, want := range map[string]int64{AssetID(77): 77, "77": 77, AlbumID(77): 0, "x": 0, "-3": 0, assetPrefix + "zz": 0} {
		got, ok := parseID(assetPrefix, s)
		if (want == 0 && ok) || (want != 0 && got != want) {
			t.Errorf("%q: %d %v", s, got, ok)
		}
	}
}
