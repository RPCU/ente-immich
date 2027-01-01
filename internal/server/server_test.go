package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/activity"
	"github.com/RPCU/ente-immich/internal/auth"
	"github.com/RPCU/ente-immich/internal/config"
	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/fakemuseum"
	"github.com/RPCU/ente-immich/internal/library"
	"github.com/RPCU/ente-immich/internal/store"
)

// fakeAuth signs in whoever it is told to.
type fakeAuth struct {
	id  auth.Identity
	err error
}

func (f *fakeAuth) Login(w http.ResponseWriter, r *http.Request, _ string, _ bool) error {
	http.Redirect(w, r, "https://issuer.example/authorize", http.StatusFound)
	return nil
}

func (f *fakeAuth) Callback(http.ResponseWriter, *http.Request) (auth.Identity, error) {
	return f.id, f.err
}

type fixture struct {
	m      *fakemuseum.Museum
	ana    *fakemuseum.Account
	auth   *fakeAuth
	store  *store.Memory
	libs   *library.Registry
	act    *activity.Tracker
	clock  time.Time
	h      http.Handler
	logs   *bytes.Buffer
	cookie string
	csrf   string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	m := fakemuseum.New()
	t.Cleanup(m.Close)
	f := &fixture{m: m, ana: m.AddAccount("ana@example.com", "pw"), store: store.NewMemory(), logs: &bytes.Buffer{}}
	f.auth = &fakeAuth{id: auth.Identity{Subject: "sub-ana", Email: " Ana@Example.com "}}
	cfg := config.Config{
		PublicURL:    "https://photos-code.example",
		BasePath:     "/apps",
		APIPublicURL: "https://photos-api.example/immich",
		ImmichURL:    "http://ente-immich.ente.svc:8081",
	}
	c := m.Client()
	f.clock = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	f.store.Now = func() time.Time { return f.clock }
	f.libs = library.NewRegistry(c)
	f.act = activity.New(func() time.Time { return f.clock })
	s, err := New(cfg, slog.New(slog.NewTextHandler(f.logs, nil)), f.auth, c, f.store, f.libs, f.act)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return f.clock }
	f.h = s.Handler()
	return f
}

// do requests a path of the page (under /apps).
func (f *fixture) do(t *testing.T, method, path string, form url.Values) (*httptest.ResponseRecorder, string) {
	t.Helper()
	return f.raw(t, method, "/apps"+path, form)
}

// raw requests any path of the host.
func (f *fixture) raw(t *testing.T, method, path string, form url.Values) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "https://photos-code.example"+path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if f.cookie != "" {
		r.Header.Set("Cookie", f.cookie)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	page := w.Body.String()
	if m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page); m != nil {
		f.csrf = m[1]
	}
	return w, page
}

// signIn goes through the callback and keeps the session cookie.
func (f *fixture) signIn(t *testing.T) {
	t.Helper()
	w, _ := f.do(t, "GET", "/callback?code=x&state=y", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/apps" {
		t.Fatalf("callback: %d %s", w.Code, w.Header())
	}
	c := w.Result().Cookies()[0]
	if c.Name != "__Host-ente-immich" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("cookie: %+v", c)
	}
	f.cookie = c.Name + "=" + c.Value
	f.do(t, "GET", "", nil)
}

func (f *fixture) post(t *testing.T, path string, fields ...string) (*httptest.ResponseRecorder, string) {
	form := url.Values{"csrf": {f.csrf}}
	for i := 0; i+1 < len(fields); i += 2 {
		form.Set(fields[i], fields[i+1])
	}
	return f.do(t, "POST", path, form)
}

var keyPattern = regexp.MustCompile(`rpcu_imm_[A-Za-z0-9_-]{43}`)

func (f *fixture) connect(t *testing.T) string {
	t.Helper()
	w, page := f.post(t, "/link", "password", "pw")
	key := keyPattern.FindString(page)
	if w.Code != 200 || key == "" {
		t.Fatalf("connect: %d %s", w.Code, page)
	}
	return key
}

func (f *fixture) keyWorks(t *testing.T, key string) bool {
	t.Helper()
	l, err := f.store.ByKey(context.Background(), key)
	return err == nil && l != nil
}

func TestSignedOutPage(t *testing.T) {
	f := setup(t)
	w, page := f.do(t, "GET", "", nil)
	if w.Code != 200 || !strings.Contains(page, `href="/apps/login"`) || strings.Contains(page, "password") {
		t.Errorf("%d %s", w.Code, page)
	}
	h := w.Header()
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("CSP: %q", csp)
	}
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers: %v", h)
	}
	if strings.Contains(page, "<script>") || strings.Contains(page, "onclick") {
		t.Error("inline script")
	}
}

func TestConnectFlow(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	_, page := f.do(t, "GET", "", nil)
	if !strings.Contains(page, `value="ana@example.com" disabled`) || !strings.Contains(page, `name="password"`) || strings.Contains(page, `name="code"`) {
		t.Fatalf("connect form: %s", page)
	}
	if w, _ := f.do(t, "POST", "/link", url.Values{"password": {"pw"}}); w.Code != http.StatusForbidden {
		t.Errorf("no CSRF token: %d", w.Code)
	}
	if w, _ := f.do(t, "POST", "/link", url.Values{"password": {"pw"}, "csrf": {"forged"}}); w.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF token: %d", w.Code)
	}
	if w, page := f.post(
		t,
		"/link",
		"password",
		"nope",
	); w.Code != 400 || !strings.Contains(page, "That master password is wrong.") ||
		strings.Contains(page, "nope") {
		t.Errorf("wrong password: %d %s", w.Code, page)
	}
	key := f.connect(t)
	_, page = f.do(t, "GET", "", nil)
	for _, want := range []string{"https://photos-api.example/immich", "http://ente-immich.ente.svc:8081", "Key made", "never used yet", "switches itself off after 90 days without use", "Disconnect", "New key", "TREK", "Dawarich"} {
		if !strings.Contains(page, want) {
			t.Errorf("linked page lacks %q", want)
		}
	}
	if strings.Contains(page, key) {
		t.Error("the key is shown again")
	}
	if !f.keyWorks(t, key) {
		t.Error("key not stored")
	}
	if l, _ := f.store.Get(context.Background(), "sub-ana"); l == nil || l.Email != "ana@example.com" {
		t.Errorf("link: %+v", l)
	}
}

func TestConnectWithTOTP(t *testing.T) {
	f := setup(t)
	f.ana.TOTP = "654321"
	f.signIn(t)
	_, page := f.post(t, "/link", "password", "pw")
	if !strings.Contains(page, `name="code"`) || strings.Contains(page, `name="password"`) || strings.Contains(page, "rpcu_imm_") {
		t.Fatalf("code step: %s", page)
	}
	if _, page := f.post(t, "/link/code", "code", "000000"); !strings.Contains(page, "That code is wrong") || !strings.Contains(page, `name="code"`) {
		t.Fatalf("wrong code: %s", page)
	}
	_, page = f.post(t, "/link/code", "code", "654321")
	if key := keyPattern.FindString(page); key == "" || !f.keyWorks(t, key) {
		t.Fatalf("right code: %s", page)
	}
}

func TestConnectAttemptsAreLimited(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	for i := 0; i < linkAttempts; i++ {
		f.post(t, "/link", "password", "nope")
	}
	if _, page := f.post(t, "/link", "password", "pw"); !strings.Contains(page, "Too many attempts") {
		t.Errorf("after %d attempts: %s", linkAttempts, page)
	}
}

// A new key needs the master password again: the server can't open the
// secrets without it (or the old key).
func TestNewKeyNeedsThePassword(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	old := f.connect(t)
	_, page := f.post(t, "/key")
	if keyPattern.FindString(page) != "" || !strings.Contains(page, `name="password"`) ||
		!strings.Contains(page, "RPCU can't unlock your keys without your key or your password") {
		t.Fatalf("new key form: %s", page)
	}
	if !f.keyWorks(t, old) {
		t.Error("asking for a new key switched the old one off")
	}
	if _, page := f.post(t, "/link", "password", "nope"); keyPattern.FindString(page) != "" || !f.keyWorks(t, old) {
		t.Errorf("wrong password: %s", page)
	}
	_, page = f.post(t, "/link", "password", "pw")
	key := keyPattern.FindString(page)
	if key == "" || key == old || !f.keyWorks(t, key) || f.keyWorks(t, old) {
		t.Errorf("new %q old %q", key, old)
	}
	if l, _ := f.store.ByKey(context.Background(), key); l == nil {
		t.Fatal("no link")
	} else if _, err := f.store.Unlock(l, old); err == nil {
		t.Error("the old key opens the new secrets")
	}
}

func TestNewKeyWithTOTP(t *testing.T) {
	f := setup(t)
	f.ana.TOTP = "654321"
	f.signIn(t)
	f.post(t, "/link", "password", "pw")
	_, page := f.post(t, "/link/code", "code", "654321")
	old := keyPattern.FindString(page)
	f.post(t, "/key")
	if _, page := f.post(t, "/link", "password", "pw"); !strings.Contains(page, `name="code"`) {
		t.Fatalf("no code step: %s", page)
	}
	_, page = f.post(t, "/link/code", "code", "654321")
	if key := keyPattern.FindString(page); key == "" || key == old || f.keyWorks(t, old) {
		t.Errorf("new %q", key)
	}
}

func TestDisconnectForgetsAndLogsOut(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	key := f.connect(t)
	if f.libs.Peek("sub-ana") == nil {
		t.Fatal("library not kept after connecting")
	}
	_, page := f.post(t, "/unlink")
	if !strings.Contains(page, "Disconnected") || !strings.Contains(page, "ended its Ente session") {
		t.Fatal(page)
	}
	if l, _ := f.store.Get(context.Background(), "sub-ana"); l != nil || f.keyWorks(t, key) {
		t.Error("link or key kept")
	}
	if f.libs.Peek("sub-ana") != nil {
		t.Error("library kept in memory")
	}
	if f.m.LoggedOut() != 1 || f.m.Token(f.ana) != nil {
		t.Errorf("Ente session not ended: %d", f.m.LoggedOut())
	}
}

// Disconnect works without the secrets: the row goes; the Ente session
// can't be ended (nobody can open its token), and the page says where to
// end it.
func TestDisconnectWithoutSecrets(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	key := f.connect(t)
	f.libs.Forget("sub-ana") // an hour without requests
	_, page := f.post(t, "/unlink")
	if !strings.Contains(page, "Disconnected") || !strings.Contains(page, "Active sessions") {
		t.Fatal(page)
	}
	if l, _ := f.store.Get(context.Background(), "sub-ana"); l != nil || f.keyWorks(t, key) {
		t.Error("link or key kept")
	}
	if f.m.LoggedOut() != 0 {
		t.Error("logged out without the secrets?")
	}
}

// After Ente refused the token, connecting again gives a new key.
func TestReconnectGivesANewKey(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	old := f.connect(t)
	_ = f.store.MarkBroken(context.Background(), "sub-ana", store.KeyHash(old))
	_, page := f.do(t, "GET", "", nil)
	if !strings.Contains(page, "Connect again") || !strings.Contains(page, "new key") || !strings.Contains(page, `name="password"`) {
		t.Fatalf("broken page: %s", page)
	}
	_, page = f.post(t, "/link", "password", "pw")
	key := keyPattern.FindString(page)
	if key == "" || key == old || !f.keyWorks(t, key) || f.keyWorks(t, old) || !strings.Contains(page, "old one stopped working") {
		t.Errorf("reconnect: %s", page)
	}
	if l, _ := f.store.Get(context.Background(), "sub-ana"); l.Broken {
		t.Error("still broken")
	}
}

// The page says when, how and by what the key was last used, with the
// counts (stored plus not yet written), the app's name escaped.
func TestActivityOnThePage(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	key := f.connect(t)
	_ = f.store.AddActivity(
		context.Background(),
		map[store.Of]store.Activity{
			store.OfKey("sub-ana", store.KeyHash(key)): {LastUsed: f.clock, Via: activity.Inside, App: "Dawarich", Reads: 10, Uploads: 2},
		},
	)
	f.clock = f.clock.Add(time.Minute)
	f.act.Record("sub-ana", store.KeyHash(key), activity.Trash, activity.Internet, "<b>Evil</b>/1")
	f.act.Record("sub-ana", store.KeyHash(key), activity.Edit, activity.Internet, "<b>Evil</b>/1")
	f.clock = f.clock.Add(5 * time.Minute)
	_, page := f.do(t, "GET", "", nil)
	for _, want := range []string{
		"Last used</dt><dd>5 min ago, by &lt;b&gt;Evil&lt;, internet",
		"10 reads, 2 uploads, 1 changes, 1 moves to trash",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "<b>Evil") {
		t.Error("app name not escaped")
	}
}

// A key switched off after 90 days: the page says so above Connect.
func TestExpiredKeyNote(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	f.connect(t)
	f.clock = f.clock.Add(91 * 24 * time.Hour)
	if _, err := f.act.Expire(context.Background(), f.store); err != nil {
		t.Fatal(err)
	}
	f.signIn(t) // the session ended long ago
	_, page := f.do(t, "GET", "", nil)
	if !strings.Contains(page, "Your key was switched off on 31 May 2026 after 90 days without use") || !strings.Contains(page, `name="password"`) {
		t.Fatalf("expired page: %s", page)
	}
	f.connect(t)
	if _, page := f.do(t, "GET", "", nil); strings.Contains(page, "switched off on") {
		t.Error("note shown after connecting again")
	}
}

func TestUnverifiedEmailIsRefused(t *testing.T) {
	f := setup(t)
	f.auth.err = auth.ErrNotVerified
	w, page := f.do(t, "GET", "/callback", nil)
	if w.Code != http.StatusForbidden || !strings.Contains(page, "not verified") || len(w.Result().Cookies()) != 0 {
		t.Errorf("%d %s", w.Code, page)
	}
	f.auth.err = errors.New("state mismatch")
	if w, _ := f.do(t, "GET", "/callback", nil); w.Code != 400 {
		t.Errorf("failed sign-in: %d", w.Code)
	}
}

func TestPostsNeedASession(t *testing.T) {
	f := setup(t)
	for _, p := range []string{"/link", "/link/code", "/key", "/unlink"} {
		if w, _ := f.do(t, "POST", p, url.Values{"csrf": {"x"}}); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

// Only the base path and /healthz are served: the host's other paths are
// ente-code's, and the API is the other port's.
func TestOnlyTheBasePathIsServed(t *testing.T) {
	f := setup(t)
	for _, p := range []string{
		"/", "/login", "/callback", "/static/copy.js", "/api/search/metadata", "/api/server/ping", "/apps/api/users/me",
		"/appsx", "/apps-old/login", "/APPS",
	} {
		if w, _ := f.raw(t, "GET", p, nil); w.Code != 404 {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/link", "/key", "/unlink", "/api/search/metadata"} {
		if w, _ := f.raw(t, "POST", p, url.Values{}); w.Code != 404 {
			t.Errorf("POST %s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/healthz", "/apps", "/apps/static/copy.js", "/apps/static/app.css"} {
		if w, _ := f.raw(t, "GET", p, nil); w.Code != 200 {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	if w, _ := f.raw(t, "GET", "/apps/", nil); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/apps" {
		t.Errorf("/apps/: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// Every link, file and form of the page stays under the base path, and the
// tabs match ente-code's.
func TestPageLinksStayUnderTheBasePath(t *testing.T) {
	f := setup(t)
	check := func(page string) {
		t.Helper()
		for _, m := range regexp.MustCompile(`(?:href|src|action)="([^"]*)"`).FindAllStringSubmatch(page, -1) {
			switch u := m[1]; {
			case u == "/" || u == "https://photos.rpcu.io": // the Sign-in codes tab, the brand
			case u == "/apps" || strings.HasPrefix(u, "/apps/"):
			default:
				t.Errorf("link outside the base path: %q", u)
			}
		}
		for _, want := range []string{
			`<a href="/">Sign-in codes</a>`, `<a href="/apps" aria-current="page">Other apps</a>`, `aria-label="RPCU Photos account"`,
			`<a class="brand" href="https://photos.rpcu.io">`, "· RPCU Photos account</title>",
		} {
			if !strings.Contains(page, want) {
				t.Errorf("missing %q", want)
			}
		}
	}
	_, page := f.do(t, "GET", "", nil)
	check(page)
	if !strings.Contains(page, `href="/apps/login"`) || !strings.Contains(page, "Never delete for good") {
		t.Error("signed-out page")
	}
	f.signIn(t)
	_, page = f.do(t, "GET", "", nil)
	check(page)
	_, page = f.post(t, "/link", "password", "pw")
	check(page)
	for _, want := range []string{`action="/apps/key"`, `action="/apps/unlink"`, "https://photos-api.example/immich", "goes to your Ente trash"} {
		if !strings.Contains(page, want) {
			t.Errorf("linked page misses %q", want)
		}
	}
}

// A failed connection is logged without the email (museum's login query
// carries it) or any address path.
func TestLogsHoldNoEmail(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	f.m.Server.Close()
	if _, page := f.post(t, "/link", "password", "pw"); !strings.Contains(page, "be reached right now") {
		t.Fatal(page)
	}
	logs := f.logs.String()
	if !strings.Contains(logs, "link failed") || strings.Contains(logs, "example.com") || strings.Contains(logs, "srp/attributes") ||
		strings.Contains(logs, "pw") {
		t.Errorf("logs: %s", logs)
	}
}

// The connect form offers the permissions, see only by default, with the
// presets (shown by the script) and the apps' hints.
func TestConnectFormPermissions(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	_, page := f.do(t, "GET", "", nil)
	for _, want := range []string{
		`name="perm" value="upload">`, `name="perm" value="change">`, `name="perm" value="trash">`,
		`data-preset="none"`, `data-preset="all"`, `class="presets" hidden`,
		"plus <b>Change</b> if you use its <i>Enrich photos</i>", "plus <b>Upload</b> if you use its photo upload",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("form lacks %q", want)
		}
	}
	if strings.Contains(page, "checked") {
		t.Error("a permission is ticked by default")
	}
	key := f.connect(t)
	if l, _ := f.store.ByKey(context.Background(), key); l == nil || l.Effective().String() != "" || l.Granted.String() != "" {
		t.Errorf("default: %+v", l)
	}
}

func TestConnectWithPermissions(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	_, page := f.post(t, "/link", "password", "pw", "perm", "upload")
	key := keyPattern.FindString(page)
	l, _ := f.store.ByKey(context.Background(), key)
	if l == nil || l.Granted.String() != "upload" {
		t.Fatalf("%+v", l)
	}
	if _, err := f.store.Unlock(l, key); err != nil {
		t.Errorf("unlock: %v", err)
	}
	_, page = f.do(t, "GET", "", nil)
	if !strings.Contains(page, `value="upload" checked>`) || !strings.Contains(page, `value="trash" disabled>`) || !strings.Contains(page, "This key may") {
		t.Error("connected view doesn't show the permissions")
	}
	// Unknown permission names are dropped.
	f.post(t, "/key")
	_, page = f.do(t, "POST", "/link", url.Values{"csrf": {f.csrf}, "password": {"pw"}, "perm": {"change", "delete-forever", "trash"}})
	l, _ = f.store.ByKey(context.Background(), keyPattern.FindString(page))
	if l == nil || l.Granted.String() != "change,trash" {
		t.Errorf("%+v", l)
	}
}

// With two factors, the permissions chosen with the password are kept for
// the code step.
func TestTOTPKeepsPermissions(t *testing.T) {
	f := setup(t)
	f.ana.TOTP = "654321"
	f.signIn(t)
	f.post(t, "/link", "password", "pw", "perm", "trash")
	_, page := f.post(t, "/link/code", "code", "654321")
	if l, _ := f.store.ByKey(context.Background(), keyPattern.FindString(page)); l == nil || l.Granted.String() != "trash" {
		t.Errorf("%+v", l)
	}
}

// Unticking applies at once, without the password; adding one is refused
// there (New key asks for the password) and New key ticks the current set.
func TestNarrowAndWiden(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	_, page := f.do(t, "POST", "/link", url.Values{"csrf": {f.csrf}, "password": {"pw"}, "perm": {"upload", "change"}})
	key := keyPattern.FindString(page)
	_, page = f.post(t, "/perms", "perm", "upload")
	l, _ := f.store.ByKey(context.Background(), key)
	if l == nil || l.Effective().String() != "upload" || !strings.Contains(page, "Saved") {
		t.Fatalf("narrow: %+v %s", l, page)
	}
	_, page = f.do(t, "POST", "/perms", url.Values{"csrf": {f.csrf}, "perm": {"upload", "trash"}})
	if !strings.Contains(page, "Adding a permission needs a new key: RPCU can&#39;t re-lock your keys without your password.") {
		t.Errorf("widen: %s", page)
	}
	if l, _ := f.store.ByKey(context.Background(), key); l.Effective().String() != "upload" {
		t.Errorf("widened without a password: %q", l.Effective().String())
	}
	if !strings.Contains(page, "Adding a permission needs a new key") {
		t.Error("connected view lacks the widening line")
	}
	_, page = f.post(t, "/key")
	if !strings.Contains(page, `value="upload" checked>`) || !strings.Contains(page, `value="trash">`) {
		t.Error("new key form doesn't start from the current permissions")
	}
	_, page = f.do(t, "POST", "/link", url.Values{"csrf": {f.csrf}, "password": {"pw"}, "perm": {"upload", "trash"}})
	if l, _ := f.store.ByKey(context.Background(), keyPattern.FindString(page)); l == nil || l.Effective().String() != "trash,upload" {
		t.Errorf("widen with new key: %+v", l)
	}
	if f.keyWorks(t, key) {
		t.Error("old key kept")
	}
}

// A New key (another tab) racing a narrowing: the page says so instead of
// "Saved".
func TestNarrowDuringNewKey(t *testing.T) {
	f := setup(t)
	f.signIn(t)
	_, page := f.do(t, "POST", "/link", url.Values{"csrf": {f.csrf}, "password": {"pw"}, "perm": {"upload", "change"}})
	f.store.BeforeNarrow = func() {
		f.store.BeforeNarrow = nil
		_ = f.store.Save(context.Background(), "sub-ana", "ana@example.com", ente.Secrets{}, store.NewKey(), store.NewPerms(store.Change))
	}
	_, page = f.post(t, "/perms", "perm", "upload")
	if !strings.Contains(page, "Your key just changed: check its permissions again.") || strings.Contains(page, "Saved") {
		t.Errorf("%s", page)
	}
}
