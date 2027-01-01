// Package auth signs people in with OpenID Connect, once per visit: it keeps
// no session, only a 10-minute cookie for the sign-in in progress.
package auth

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/RPCU/ente-immich/internal/config"
)

const (
	// __Secure- (not __Host-) because the cookie is only sent to /callback.
	loginCookie = "__Secure-ente-immich-login"
	loginTTL    = 10 * time.Minute
	// maxAge is how recently the person must have proven who they are at the
	// provider (OIDC max_age): the page is about who is at the keyboard now.
	maxAge    = 10 * time.Minute
	clockSkew = time.Minute
	// jwksRefresh is the least time between two downloads of the provider's
	// keys, so that tokens with made-up key IDs can't make us hammer it.
	jwksRefresh = time.Minute
)

// ErrNotVerified means the provider does not vouch for the email.
var ErrNotVerified = errors.New("the email is not verified")

// Identity is who signed in, and where they were going (Next, as given to
// Login: the caller validates it).
type Identity struct {
	Subject string
	Email   string
	Next    string
}

type login struct {
	State    string    `json:"state"`
	Nonce    string    `json:"nonce"`
	Verifier string    `json:"verifier"`
	Next     string    `json:"next,omitempty"`
	Expires  time.Time `json:"exp"`
}

type provider struct {
	Issuer   string `json:"issuer"`
	Auth     string `json:"authorization_endpoint"`
	Token    string `json:"token_endpoint"`
	UserInfo string `json:"userinfo_endpoint"`
	JWKS     string `json:"jwks_uri"`
}

// Auth is the OpenID Connect client.
type Auth struct {
	cfg  config.Config
	aead cipher.AEAD
	http *http.Client
	now  func() time.Time

	mu        sync.Mutex
	provider  *provider
	keys      map[string]*rsa.PublicKey
	keysFetch time.Time
}

// New makes a client whose cookie key is random and only in memory: a restart
// only breaks the sign-ins in progress, and there is no secret to manage.
func New(cfg config.Config, client *http.Client) (*Auth, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Auth{cfg: cfg, aead: aead, http: client, now: time.Now}, nil
}

func (a *Auth) redirectURI() string { return a.cfg.PublicURL + "/callback" }

func (a *Auth) setLogin(w http.ResponseWriter, l login) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	// The cookie name is authenticated too.
	value := base64.RawURLEncoding.EncodeToString(a.aead.Seal(nil, nil, b, []byte(loginCookie)))
	http.SetCookie(w, &http.Cookie{
		Name: loginCookie, Value: value, Path: "/callback", MaxAge: int(loginTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (a *Auth) takeLogin(w http.ResponseWriter, r *http.Request) (login, bool) {
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Path: "/callback", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	var l login
	c, err := r.Cookie(loginCookie)
	if err != nil {
		return l, false
	}
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return l, false
	}
	b, err = a.aead.Open(nil, nil, b, []byte(loginCookie))
	if err != nil || json.Unmarshal(b, &l) != nil {
		return l, false
	}
	return l, a.now().Before(l.Expires) && l.State != "" && l.Nonce != "" && l.Verifier != ""
}

func (a *Auth) discover(ctx context.Context) (*provider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider != nil {
		return a.provider, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	var p provider
	if err := a.json(req, &p); err != nil {
		return nil, err
	}
	if p.Issuer != a.cfg.Issuer {
		return nil, fmt.Errorf("the provider calls itself %q", p.Issuer)
	}
	for _, u := range []string{p.Auth, p.Token, p.UserInfo, p.JWKS} {
		if !strings.HasPrefix(u, "https://") {
			return nil, fmt.Errorf("the provider's address %q is not https", u)
		}
	}
	a.provider = &p
	return a.provider, nil
}

func (a *Auth) json(req *http.Request, out any) error {
	res, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", req.URL.Path, res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}

// Login sends the browser to the provider. next travels in the encrypted
// login cookie and comes back in Identity.Next. selectAccount asks the
// provider to let the person pick (or add) an account.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request, next string, selectAccount bool) error {
	p, err := a.discover(r.Context())
	if err != nil {
		return err
	}
	l := login{State: rand.Text(), Nonce: rand.Text(), Verifier: rand.Text() + rand.Text(), Next: next, Expires: a.now().Add(loginTTL)}
	if err := a.setLogin(w, l); err != nil {
		return err
	}
	challenge := sha256.Sum256([]byte(l.Verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {a.cfg.ClientID},
		"redirect_uri":          {a.redirectURI()},
		"scope":                 {"openid email"},
		"state":                 {l.State},
		"nonce":                 {l.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"max_age":               {fmt.Sprint(int(maxAge.Seconds()))},
	}
	if selectAccount {
		q.Set("prompt", "select_account")
	}
	http.Redirect(w, r, p.Auth+"?"+q.Encode(), http.StatusFound)
	return nil
}

type claims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      audience `json:"aud"`
	AuthParty     string   `json:"azp"`
	Expires       int64    `json:"exp"`
	Nonce         string   `json:"nonce"`
	AuthTime      int64    `json:"auth_time"`
	Email         string   `json:"email"`
	EmailVerified *bool    `json:"email_verified"`
}

// audience is a string or a list of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

// Callback finishes the sign-in. It returns ErrNotVerified when the provider
// does not say the email is verified.
func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) (Identity, error) {
	l, ok := a.takeLogin(w, r)
	q := r.URL.Query()
	if !ok || subtle.ConstantTimeCompare([]byte(l.State), []byte(q.Get("state"))) != 1 {
		return Identity{}, errors.New("the sign-in expired or was started elsewhere")
	}
	if e := q.Get("error"); e != "" {
		return Identity{}, fmt.Errorf("the provider refused: %.60q", e)
	}
	if q.Get("code") == "" {
		return Identity{}, errors.New("the provider sent no code")
	}
	p, err := a.discover(r.Context())
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {q.Get("code")},
		"redirect_uri":  {a.redirectURI()},
		"code_verifier": {l.Verifier},
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(a.cfg.ClientID), url.QueryEscape(a.cfg.ClientSecret))
	var tok struct {
		ID     string `json:"id_token"`
		Access string `json:"access_token"`
	}
	if err := a.json(req, &tok); err != nil {
		return Identity{}, err
	}
	c, err := a.verify(r.Context(), p, tok.ID, l.Nonce)
	if err != nil {
		return Identity{}, err
	}
	// Zitadel leaves the email out of the ID token unless the app asks for
	// it; userinfo always has it.
	if c.Email == "" || c.EmailVerified == nil {
		if err := a.userInfo(r.Context(), p, tok.Access, &c); err != nil {
			return Identity{}, err
		}
	}
	if c.Email == "" || c.EmailVerified == nil || !*c.EmailVerified {
		return Identity{}, ErrNotVerified
	}
	return Identity{Subject: c.Subject, Email: c.Email, Next: l.Next}, nil
}

func (a *Auth) userInfo(ctx context.Context, p *provider, token string, c *claims) error {
	if token == "" {
		return errors.New("the provider sent no access token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.UserInfo, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	var info claims
	if err := a.json(req, &info); err != nil {
		return err
	}
	if info.Subject == "" || info.Subject != c.Subject {
		return errors.New("userinfo is about someone else")
	}
	// Both from the same place: never an email from one and its "verified"
	// from the other.
	c.Email, c.EmailVerified = info.Email, info.EmailVerified
	return nil
}

// verify checks the ID token's RS256 signature against the provider's keys,
// then its claims.
func (a *Auth) verify(ctx context.Context, p *provider, token, nonce string) (claims, error) {
	var c claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, errors.New("the ID token is malformed")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if b, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || json.Unmarshal(b, &header) != nil {
		return c, errors.New("the ID token is malformed")
	}
	if header.Alg != "RS256" {
		return c, fmt.Errorf("the ID token is signed with %.20q, only RS256 is accepted", header.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return c, errors.New("the ID token is malformed")
	}
	key, err := a.key(ctx, p, header.Kid)
	if err != nil {
		return c, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return c, errors.New("the ID token's signature is wrong")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(b, &c) != nil {
		return c, errors.New("the ID token is malformed")
	}
	switch {
	case c.Issuer != a.cfg.Issuer:
		return c, errors.New("the ID token is from another issuer")
	case !slices.Contains(c.Audience, a.cfg.ClientID):
		return c, errors.New("the ID token is for another app")
	case len(c.Audience) > 1 && c.AuthParty != "" && c.AuthParty != a.cfg.ClientID:
		return c, errors.New("the ID token was issued to another app")
	case c.Expires == 0 || a.now().After(time.Unix(c.Expires, 0).Add(clockSkew)):
		return c, errors.New("the ID token expired")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1:
		return c, errors.New("the ID token is from another sign-in")
	case c.Subject == "":
		return c, errors.New("the ID token names nobody")
	case c.AuthTime == 0 || a.now().Sub(time.Unix(c.AuthTime, 0)) > maxAge+clockSkew:
		// OIDC Core 3.1.2.1: auth_time is required when max_age was asked.
		return c, errors.New("the sign-in at the provider is too old")
	}
	return c, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// key returns the provider's signing key with this ID, downloading the keys
// again (at most once a minute) when it is unknown: providers rotate them.
func (a *Auth) key(ctx context.Context, p *provider, kid string) (*rsa.PublicKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if k, ok := a.keys[kid]; ok {
		return k, nil
	}
	if !a.keysFetch.IsZero() && a.now().Sub(a.keysFetch) < jwksRefresh {
		return nil, errors.New("the ID token is signed with an unknown key")
	}
	a.keysFetch = a.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.JWKS, nil)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := a.json(req, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 || len(n) < 256 {
			continue // malformed, or under 2048 bits
		}
		exp := int(new(big.Int).SetBytes(e).Int64())
		if exp < 3 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}
	}
	a.keys = keys
	if k, ok := a.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("the ID token is signed with an unknown key")
}
