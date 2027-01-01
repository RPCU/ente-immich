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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/activity"
	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/fakemuseum"
	"github.com/RPCU/ente-immich/internal/library"
	"github.com/RPCU/ente-immich/internal/store"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

func ptr[T any](v T) *T { return &v }

// hiddenPhoto is the content of ana's hidden photo "h".
var hiddenPhoto = fakemuseum.JPEG(64, 48, false)

func day(d int) time.Time { return time.Date(2024, 5, d, 12, 0, 0, 0, time.UTC) }

type fixture struct {
	m      *fakemuseum.Museum
	api    *API
	srv    *httptest.Server
	store  *store.Memory
	logs   *bytes.Buffer
	keyAna string
	keyBo  string
	// tokenAna is ana's Ente token, as text (the library's copy is wiped
	// on drop).
	tokenAna string
	act      *activity.Tracker
	clock    time.Time
	ids      map[string]int64
	albums   map[string]int64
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
	f.ids["h"] = m.AddFile(hidden, fakemuseum.FileSpec{Name: "h.jpg", Taken: day(4), Content: hiddenPhoto})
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
		if email == "ana@example.com" {
			f.tokenAna = base64.URLEncoding.EncodeToString(s.Token)
		}
		if err := f.store.Save(context.Background(), "sub-"+strings.Split(email, "@")[0], email, s, *key, store.NewPerms(store.AllPerms...)); err != nil {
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
	f.clock = day(20)
	f.act = activity.New(func() time.Time { return f.clock })
	f.api = New(
		slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{ReplaceAttr: noTime})),
		f.store,
		libs,
		Options{
			TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			Activity:       f.act, PageURL: "https://photos-code.example/apps",
		},
	)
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

// Wrong keys are limited per client; a valid key from the same client
// keeps working (it is looked up first).
func TestFailedAuthIsRateLimited(t *testing.T) {
	f := setup(t)
	for i := 0; i < failedAuthLimit; i++ {
		if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", "203.0.113.9"); res.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", "203.0.113.9"); res.StatusCode != 429 {
		t.Errorf("after %d failures: %d", failedAuthLimit, res.StatusCode)
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil, "X-Forwarded-For", "203.0.113.9"); res.StatusCode != 200 {
		t.Errorf("a valid key from the limited client: %d", res.StatusCode)
	}
	if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", "198.51.100.1"); res.StatusCode != 401 {
		t.Errorf("another client: %d", res.StatusCode)
	}
}

// Behind the trusted gateway, only the entry it appends counts; a client's
// own X-Forwarded-For entries can't pick the bucket.
func TestSpoofedForwardedForDoesNotEscapeTheLimit(t *testing.T) {
	f := setup(t)
	for i := 0; i < failedAuthLimit; i++ {
		spoof := fmt.Sprintf("10.0.0.%d, 203.0.113.9", i)
		if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", spoof); res.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", "10.9.9.9, 203.0.113.9"); res.StatusCode != 429 {
		t.Errorf("spoofed first entries escaped the limit: %d", res.StatusCode)
	}
}

// From a peer that is not a trusted proxy, X-Forwarded-For is ignored.
func TestForwardedForIgnoredFromUntrustedPeers(t *testing.T) {
	f := setup(t)
	f.api.trusted = nil
	for i := 0; i < failedAuthLimit; i++ {
		f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
	}
	if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", "192.0.2.77"); res.StatusCode != 429 {
		t.Errorf("a new X-Forwarded-For escaped the limit: %d", res.StatusCode)
	}
}

// Past the global budget, wrong keys are delayed, not refused.
func TestInvalidBudgetOnlyDelays(t *testing.T) {
	f := setup(t)
	f.api.invalid = newLimiter(2, time.Minute)
	delays := 0
	f.api.delay = func(context.Context) { delays++ }
	for i := 0; i < 4; i++ {
		if res, _ := f.do(t, "GET", "/api/users/me", "rpcu_imm_wrong", nil, "X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i)); res.StatusCode != 401 {
			t.Errorf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if delays != 2 {
		t.Errorf("%d delays", delays)
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 200 || delays != 2 {
		t.Errorf("a valid key: %d, delays %d", res.StatusCode, delays)
	}
}

func TestInFlightPerKeyIsCapped(t *testing.T) {
	f := setup(t)
	for i := 0; i < keyInFlight; i++ {
		f.api.enter("sub-ana")
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 429 {
		t.Errorf("ana over the cap: %d", res.StatusCode)
	}
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyBo, nil); res.StatusCode != 200 {
		t.Errorf("bo: %d", res.StatusCode)
	}
	f.api.leave("sub-ana")
	if res, _ := f.do(t, "GET", "/api/users/me", f.keyAna, nil); res.StatusCode != 200 {
		t.Errorf("ana after one left: %d", res.StatusCode)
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
	link, _ := f.store.Get(context.Background(), "sub-ana")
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
	for _, secret := range []string{f.keyAna, "rpcu_imm_", "wrongkey", f.tokenAna, "a.jpg", "48.85", "2.35", "Paris", "?"} {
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

// Only allowlisted types are served for display: a "video" named x.html or
// x.svg is an octet-stream download.
func TestOnlySafeTypesInline(t *testing.T) {
	f := setup(t)
	camera := f.m.Collection("Camera")
	html := f.m.AddFile(camera, fakemuseum.FileSpec{Name: "x.html", Video: true, Content: []byte("<script>alert(1)</script>")})
	svg := f.m.AddFile(camera, fakemuseum.FileSpec{Name: "x.svg", Video: true, Content: []byte("<svg/>")})
	gif := f.m.AddFile(camera, fakemuseum.FileSpec{Name: "x.gif", Content: []byte("GIF89a")})
	f.api.libs.Forget("sub-ana")
	for _, tc := range []struct {
		path, wantType, wantDisposition string
	}{
		{"/api/assets/" + AssetID(html) + "/video/playback", "application/octet-stream", "attachment"},
		{"/api/assets/" + AssetID(svg) + "/original", "application/octet-stream", "attachment"},
		{"/api/assets/" + AssetID(svg) + "/video/playback", "application/octet-stream", "attachment"},
		{"/api/assets/" + AssetID(gif) + "/thumbnail?size=fullsize", "image/gif", "inline"},
		{"/api/assets/" + AssetID(f.ids["b"]) + "/video/playback", "video/quicktime", "inline"},
	} {
		res, _ := f.do(t, "GET", tc.path, f.keyAna, nil)
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != tc.wantType ||
			!strings.HasPrefix(res.Header.Get("Content-Disposition"), tc.wantDisposition) || res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %q %q", tc.path, res.StatusCode, res.Header.Get("Content-Type"), res.Header.Get("Content-Disposition"))
		}
		if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
			t.Errorf("CSP %q", csp)
		}
	}
}

func TestHugePagesAndRanges(t *testing.T) {
	f := setup(t)
	_, body := f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]any{"page": maxPage, "size": 1000})
	if !strings.Contains(string(body), `"items":[]`) {
		t.Errorf("a page past the end: %s", body)
	}
	if res, _ := f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]any{"page": "9223372036854775807"}); res.StatusCode != 400 {
		t.Errorf("an absurd page: %d", res.StatusCode)
	}
	ids := make([]string, maxAlbumIDs+1)
	for i := range ids {
		ids[i] = AlbumID(int64(i + 1))
	}
	if res, _ := f.do(t, "POST", "/api/search/metadata", f.keyAna, map[string]any{"albumIds": ids}); res.StatusCode != 400 {
		t.Errorf("too many albumIds: %d", res.StatusCode)
	}
	b := "/api/assets/" + AssetID(f.ids["b"]) + "/video/playback"
	if res, body := f.do(t, "GET", b, f.keyAna, nil, "Range", "bytes=0-1,4-5"); res.StatusCode != 200 || string(body) != "0123456789movie" {
		t.Errorf("several ranges: %d %q", res.StatusCode, body)
	}
	if res, _ := f.do(t, "GET", b, f.keyAna, nil, "Range", "bytes=9000000000000-"); res.StatusCode != 416 {
		t.Errorf("far range: %d", res.StatusCode)
	}
}

// Failed downloads are logged without their signed address.
func TestLogsHoldNoSignedAddresses(t *testing.T) {
	f := setup(t)
	f.m.Storage.Close()
	if res, _ := f.do(t, "GET", "/api/assets/"+AssetID(f.ids["a"])+"/thumbnail", f.keyAna, nil); res.StatusCode != 502 {
		t.Fatalf("%d", res.StatusCode)
	}
	logs := f.logs.String()
	if !strings.Contains(logs, "ente failed") || strings.Contains(logs, "X-Amz-Signature") || strings.Contains(logs, "sekrit") ||
		strings.Contains(logs, "/thumb/") || strings.Contains(logs, "@example.com") {
		t.Errorf("logs: %s", logs)
	}
}
