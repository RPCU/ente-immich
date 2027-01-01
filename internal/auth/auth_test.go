package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/config"
)

// fakeProvider is a minimal OpenID provider signing with its own RSA key.
type fakeProvider struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	kid   string
	nonce string
	// claims and header change the ID token; userinfo is served as is.
	claims   func(c map[string]any)
	header   map[string]any
	userinfo map[string]any
	// gotVerifier is the PKCE verifier the token request carried.
	gotVerifier string
}

func newProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{key: key, kid: "k1"}
	mux := http.NewServeMux()
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	base := p.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"userinfo_endpoint": base + "/userinfo", "jwks_uri": base + "/keys",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		e := big.NewInt(int64(key.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "kid": p.kid,
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(e),
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "client" || secret != "secret" || r.FormValue("code") != "the-code" {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		p.gotVerifier = r.FormValue("code_verifier")
		now := time.Now().Unix()
		c := map[string]any{
			"iss": base, "sub": "user-1", "aud": []string{"client", "project"}, "azp": "client",
			"exp": now + 300, "iat": now, "auth_time": now - 5, "nonce": p.nonce,
			"email": "Someone@Example.org", "email_verified": true,
		}
		if p.claims != nil {
			p.claims(c)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": p.sign(t, c), "access_token": "access"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" || p.userinfo == nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(p.userinfo)
	})
	return p
}

func (p *fakeProvider) sign(t *testing.T, c map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": "RS256", "kid": p.kid, "typ": "JWT"}
	for k, v := range p.header {
		h[k] = v
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	signed := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// start runs Login and returns the browser's cookie and the authorize query.
func start(t *testing.T, a *Auth, p *fakeProvider) (*http.Cookie, url.Values) {
	t.Helper()
	return startNext(t, a, p, "")
}

func startNext(t *testing.T, a *Auth, p *fakeProvider, next string) (*http.Cookie, url.Values) {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := a.Login(rec, httptest.NewRequest(http.MethodGet, "/login", nil), next, next == "switch"); err != nil {
		t.Fatal(err)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), p.srv.URL+"/authorize?") {
		t.Fatalf("redirect to %q", rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("%d cookies", len(cookies))
	}
	c := cookies[0]
	if !c.Secure || !c.HttpOnly || c.Path != "/" || c.Name != "__Host-ente-immich-login" || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 600 {
		t.Errorf("weak login cookie: %+v", c)
	}
	p.nonce = loc.Query().Get("nonce")
	return c, loc.Query()
}

func finish(a *Auth, cookie *http.Cookie, state string) (Identity, error) {
	req := httptest.NewRequest(http.MethodGet, "/callback?code=the-code&state="+url.QueryEscape(state), nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return a.Callback(httptest.NewRecorder(), req)
}

func setup(t *testing.T) (*Auth, *fakeProvider) {
	t.Helper()
	p := newProvider(t)
	a, err := New(
		config.Config{Issuer: p.srv.URL, ClientID: "client", ClientSecret: "secret", PublicURL: "https://code.example", BasePath: "/apps"},
		p.srv.Client(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return a, p
}

func TestCallbackSucceeds(t *testing.T) {
	a, p := setup(t)
	cookie, q := start(t, a, p)
	for k, want := range map[string]string{
		"scope": "openid email", "response_type": "code", "code_challenge_method": "S256",
		"redirect_uri": "https://code.example/apps/callback", "client_id": "client", "max_age": "600",
	} {
		if q.Get(k) != want {
			t.Errorf("authorize %s = %q, want %q", k, q.Get(k), want)
		}
	}
	id, err := finish(a, cookie, q.Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "Someone@Example.org" || id.Subject != "user-1" {
		t.Errorf("identity %+v", id)
	}
	sum := sha256.Sum256([]byte(p.gotVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") {
		t.Error("the token request's verifier does not match the PKCE challenge")
	}
}

func TestCallbackRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		claims     func(c map[string]any)
		header     map[string]any
		userinfo   map[string]any
		state      func(real string) string
		noCookie   bool
		otherKey   bool
		notVerfied bool
	}{
		"state mismatch":          {state: func(string) string { return "forged" }},
		"no state":                {state: func(string) string { return "" }},
		"no login cookie":         {noCookie: true},
		"email_verified false":    {claims: func(c map[string]any) { c["email_verified"] = false }, notVerfied: true},
		"email_verified a string": {claims: func(c map[string]any) { c["email_verified"] = "true" }},
		"email_verified missing, userinfo has none": {
			claims:   func(c map[string]any) { delete(c, "email_verified") },
			userinfo: map[string]any{"sub": "user-1", "email": "someone@example.org"}, notVerfied: true,
		},
		"userinfo about someone else": {
			claims:   func(c map[string]any) { delete(c, "email"); delete(c, "email_verified") },
			userinfo: map[string]any{"sub": "user-2", "email": "someone@example.org", "email_verified": true},
		},
		"wrong audience":      {claims: func(c map[string]any) { c["aud"] = "other" }},
		"issued to other app": {claims: func(c map[string]any) { c["azp"] = "other" }},
		"wrong nonce":         {claims: func(c map[string]any) { c["nonce"] = "other" }},
		"wrong issuer":        {claims: func(c map[string]any) { c["iss"] = "https://evil.example" }},
		"expired":             {claims: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		"old sign-in":         {claims: func(c map[string]any) { c["auth_time"] = time.Now().Add(-time.Hour).Unix() }},
		"no auth_time":        {claims: func(c map[string]any) { delete(c, "auth_time") }},
		"alg none":            {header: map[string]any{"alg": "none"}},
		"alg HS256":           {header: map[string]any{"alg": "HS256"}},
		"unknown key":         {header: map[string]any{"kid": "k2"}},
		"signed by another":   {otherKey: true},
	} {
		t.Run(name, func(t *testing.T) {
			a, p := setup(t)
			p.claims, p.header, p.userinfo = tc.claims, tc.header, tc.userinfo
			if tc.otherKey {
				other, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				// /keys keeps serving the first key; tokens get signed with this one.
				p.key = other
			}
			cookie, q := start(t, a, p)
			state := q.Get("state")
			if tc.state != nil {
				state = tc.state(state)
			}
			if tc.noCookie {
				cookie = nil
			}
			id, err := finish(a, cookie, state)
			if err == nil {
				t.Fatalf("accepted: %+v", id)
			}
			if tc.notVerfied != errors.Is(err, ErrNotVerified) {
				t.Errorf("error %v, want ErrNotVerified: %v", err, tc.notVerfied)
			}
		})
	}
}

func TestUserinfoFallback(t *testing.T) {
	a, p := setup(t)
	p.claims = func(c map[string]any) { delete(c, "email"); delete(c, "email_verified") }
	p.userinfo = map[string]any{"sub": "user-1", "email": "someone@example.org", "email_verified": true}
	cookie, q := start(t, a, p)
	id, err := finish(a, cookie, q.Get("state"))
	if err != nil || id.Email != "someone@example.org" {
		t.Fatalf("got %+v, %v", id, err)
	}
}

func TestLoginCookieIsSingleUse(t *testing.T) {
	a, p := setup(t)
	cookie, q := start(t, a, p)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/callback?code=the-code&state="+url.QueryEscape(q.Get("state")), nil)
	req.AddCookie(cookie)
	if _, err := a.Callback(rec, req); err != nil {
		t.Fatal(err)
	}
	cleared := rec.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Errorf("the login cookie is not cleared: %+v", cleared)
	}
}

func TestTamperedCookieRejected(t *testing.T) {
	a, p := setup(t)
	cookie, q := start(t, a, p)
	b, _ := base64.RawURLEncoding.DecodeString(cookie.Value)
	b[len(b)-1] ^= 1
	cookie.Value = base64.RawURLEncoding.EncodeToString(b)
	if _, err := finish(a, cookie, q.Get("state")); err == nil {
		t.Fatal("a tampered cookie was accepted")
	}
}

// The hand-off target rides in the encrypted cookie, not in anything the
// provider or the browser could change.
func TestNextComesBackFromTheCookie(t *testing.T) {
	a, p := setup(t)
	cookie, q := startNext(t, a, p, "verify")
	if strings.Contains(q.Encode(), "verify") {
		t.Error("next leaked into the authorize request")
	}
	id, err := finish(a, cookie, q.Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	if id.Next != "verify" {
		t.Errorf("next %q", id.Next)
	}
}

func TestSelectAccountAddsPrompt(t *testing.T) {
	a, p := setup(t)
	_, q := startNext(t, a, p, "switch")
	if q.Get("prompt") != "select_account" {
		t.Errorf("prompt %q", q.Get("prompt"))
	}
	_, q = startNext(t, a, p, "login")
	if q.Has("prompt") {
		t.Errorf("prompt %q without asking", q.Get("prompt"))
	}
}
