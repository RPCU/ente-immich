// Package server serves the setup page ("Other apps" in the RPCU Photos
// account): sign in with RPCU, connect your Ente account with its master
// password, get an API key for Immich apps. Everything lives under
// cfg.BasePath (the host's / is ente-code's sign-in code page); it never
// serves /api: that is the other port's.
package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/RPCU/ente-immich/internal/activity"
	"github.com/RPCU/ente-immich/internal/auth"
	"github.com/RPCU/ente-immich/internal/config"
	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/library"
	"github.com/RPCU/ente-immich/internal/store"
	"github.com/RPCU/ente-immich/web"
)

const (
	sessionCookie = "__Host-ente-immich"
	sessionTTL    = 30 * time.Minute
	// At most linkAttempts password or code tries per person per linkWindow.
	linkAttempts = 5
	linkWindow   = 15 * time.Minute
	// pendingTTL is how long a login waits for its two-factor code.
	pendingTTL = 5 * time.Minute
	// argonWait is how long a connection waits for the login slot.
	argonWait = 20 * time.Second
)

// Authenticator signs people in. *auth.Auth is the real one.
type Authenticator interface {
	Login(w http.ResponseWriter, r *http.Request, next string, selectAccount bool) error
	Callback(w http.ResponseWriter, r *http.Request) (auth.Identity, error)
}

// Linker logs in to and out of Ente. *ente.Client is the real one.
type Linker interface {
	Login(ctx context.Context, email, password string) (ente.Secrets, *ente.Pending, error)
	CompleteTOTP(ctx context.Context, p *ente.Pending, code string) (ente.Secrets, error)
	Logout(ctx context.Context, s ente.Secrets) error
}

// Server is the setup page.
type Server struct {
	cfg    config.Config
	log    *slog.Logger
	auth   Authenticator
	linker Linker
	store  store.Store
	libs   *library.Registry
	act    *activity.Tracker
	tmpl   *template.Template
	aead   cipher.AEAD
	now    func() time.Time

	// argon is one login at a time: Ente's key derivation can take 1 GB.
	argon    chan struct{}
	mu       sync.Mutex
	attempts map[string][]time.Time
	pending  map[string]pending
}

// pending is a login waiting for its two-factor code, in memory only.
type pending struct {
	login   *ente.Pending
	perms   store.Perms
	expires time.Time
}

// New makes the page. Sessions are sealed with a random in-memory key: a
// restart only asks people to sign in again.
func New(cfg config.Config, log *slog.Logger, a Authenticator, l Linker, s store.Store, libs *library.Registry, act *activity.Tracker) (*Server, error) {
	if act == nil {
		act = activity.New(nil)
	}
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"date": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2 January 2006, 15:04 UTC")
		},
		"day":      func(t time.Time) string { return t.UTC().Format("2 January 2006") },
		"has":      func(p store.Perms, name string) bool { return p[store.Perm(name)] },
		"allperms": func() store.Perms { return store.NewPerms(store.AllPerms...) },
		// boxes gives the permission boxes what is ticked and what may be.
		"boxes": func(checked, allowed store.Perms) map[string]store.Perms {
			return map[string]store.Perms{"Checked": checked, "Allowed": allowed}
		},
	}).ParseFS(web.FS, "templates/*.html")
	if err != nil {
		return nil, err
	}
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
	return &Server{
		cfg: cfg, log: log, auth: a, linker: l, store: s, libs: libs, act: act, tmpl: tmpl, aead: aead, now: time.Now,
		argon: make(chan struct{}, 1), attempts: map[string][]time.Time{}, pending: map[string]pending{},
	}, nil
}

// Handler routes the requests: the page under the base path, and /healthz.
// Anything else is not found.
func (s *Server) Handler() http.Handler {
	static, err := fs.Sub(web.FS, "static")
	if err != nil {
		panic(err)
	}
	b := s.cfg.BasePath
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.Handle("GET "+b+"/static/", http.StripPrefix(b+"/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET "+b, s.home)
	mux.HandleFunc("GET "+b+"/{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, b, http.StatusMovedPermanently) })
	mux.HandleFunc("GET "+b+"/login", s.login)
	mux.HandleFunc("GET "+b+"/callback", s.callback)
	mux.HandleFunc("POST "+b+"/link", s.withSession(s.link))
	mux.HandleFunc("POST "+b+"/link/code", s.withSession(s.linkCode))
	mux.HandleFunc("POST "+b+"/link/cancel", s.withSession(s.linkCancel))
	mux.HandleFunc("POST "+b+"/key", s.withSession(s.newKey))
	mux.HandleFunc("POST "+b+"/unlink", s.withSession(s.unlink))
	mux.HandleFunc("POST "+b+"/perms", s.withSession(s.narrow))
	mux.HandleFunc("/", http.NotFound)
	return headers(mux)
}

// headers applies to every answer: nothing is cached (keys are secrets),
// nothing runs but our own files, and the page can't be framed.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

type session struct {
	Subject string    `json:"sub"`
	Email   string    `json:"email"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"exp"`
}

func (s *Server) setSession(w http.ResponseWriter, sess session) error {
	b, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	// Lax: the cookie must come along on the redirect back from the sign-in.
	// Every form also carries the session's CSRF token.
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: base64.RawURLEncoding.EncodeToString(s.aead.Seal(nil, nil, b, []byte(sessionCookie))),
		Path: "/", MaxAge: int(sessionTTL.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (s *Server) getSession(r *http.Request) (session, bool) {
	var sess session
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return sess, false
	}
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return sess, false
	}
	b, err = s.aead.Open(nil, nil, b, []byte(sessionCookie))
	if err != nil || json.Unmarshal(b, &sess) != nil {
		return sess, false
	}
	return sess, s.now().Before(sess.Expires) && sess.Subject != "" && sess.Email != "" && sess.CSRF != ""
}

type sessionHandler func(w http.ResponseWriter, r *http.Request, sess session)

// withSession requires a signed-in person and the form's CSRF token.
func (s *Server) withSession(next sessionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.getSession(r)
		if !ok {
			s.render(w, http.StatusUnauthorized, page{Title: "Signed out", Problem: "Your session ended. Sign in again."})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<12)
		if err := r.ParseForm(); err != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(sess.CSRF)) != 1 {
			s.render(w, http.StatusForbidden, page{Title: "Refused", Problem: "This form is out of date. Reload the page and try again."})
			return
		}
		next(w, r, sess)
	}
}

// page is everything the template shows.
type page struct {
	Title    string
	Email    string
	CSRF     string
	Problem  string
	Notice   string
	Linked   bool
	Broken   bool
	HasKey   bool
	NeedCode bool
	APIKey   string
	// Since, LastSync and Photos describe a link.
	Since    time.Time
	LastSync time.Time
	Photos   int
	Synced   bool
	// PublicURL is for apps outside RPCU (TREK…), InternalURL for Dawarich.
	PublicURL   string
	InternalURL string
	// Base is the page's path (links, forms, files).
	Base string
	// Rekey asks for the password again to make a new key.
	Rekey bool
	// Perms is what the key may do now; Choose what the connect form ticks.
	Perms, Choose store.Perms
	// Expired is when the person's last key was switched off (zero: never).
	Expired time.Time
	// Activity is the key's use since it was made; LastUsed says it in
	// words ("5 min ago").
	Activity store.Activity
	LastUsed string
}

func (s *Server) render(w http.ResponseWriter, status int, p page) {
	if p.Title == "" {
		p.Title = "Other apps"
	}
	p.Base = s.cfg.BasePath
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl.ExecuteTemplate(w, "page.html", p); err != nil {
		s.log.Warn("render", "error", ente.SafeError(err))
	}
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.getSession(r)
	if !ok {
		s.render(w, http.StatusOK, page{})
		return
	}
	s.show(w, r, sess, page{})
}

// show renders the signed-in page with what the store knows, plus extra
// (key, notice, problem).
func (s *Server) show(w http.ResponseWriter, r *http.Request, sess session, extra page) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	link, err := s.store.Get(ctx, sess.Subject)
	if err != nil {
		s.log.Warn("reading links", "error", ente.SafeError(err))
		s.render(w, http.StatusServiceUnavailable, page{Title: "Unavailable", Problem: "The bridge's database can't be reached. Try again in a minute."})
		return
	}
	p := extra
	p.Email, p.CSRF, p.PublicURL, p.InternalURL = sess.Email, sess.CSRF, s.cfg.APIPublicURL, s.cfg.ImmichURL
	if link != nil {
		p.Linked, p.Broken, p.HasKey, p.Since = true, link.Broken, link.HasKey, link.Created
		p.Perms = link.Effective()
		if link.PermsTampered {
			s.log.Warn("permissions don't match their MAC: see only", "sub", sess.Subject)
		}
		p.Activity = link.Activity.Add(s.act.Pending(sess.Subject, link.KeyHash))
		if !p.Activity.LastUsed.IsZero() {
			p.LastUsed = activity.Ago(p.Activity.LastUsed, s.now())
		}
		// Known only while an app used the key in the last hour: the page
		// itself can't open the library.
		if lib := s.libs.Peek(sess.Subject); lib != nil {
			st := lib.Stats()
			p.Synced, p.Photos, p.LastSync = !st.LastSync.IsZero(), st.Photos, st.LastSync
		}
	} else if at, err := s.store.ExpiredFor(ctx, sess.Subject); err == nil && at != nil {
		p.Expired = *at
	}
	p.NeedCode = s.hasPending(sess.Subject)
	if p.Choose == nil {
		p.Choose = store.Perms{} // see only, unless a form chose otherwise
	}
	status := http.StatusOK
	if p.Problem != "" {
		status = http.StatusBadRequest
	}
	s.render(w, status, p)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if err := s.auth.Login(w, r, "", false); err != nil {
		s.log.Warn("login", "error", ente.SafeError(err))
		s.render(w, http.StatusBadGateway, page{Title: "Sign-in unavailable", Problem: "The RPCU sign-in can't be reached right now. Try again in a minute."})
	}
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	id, err := s.auth.Callback(w, r)
	switch {
	case errors.Is(err, auth.ErrNotVerified):
		s.log.Warn("refused: email not verified", "sub", id.Subject)
		s.render(w, http.StatusForbidden, page{
			Title:   "Email not verified",
			Problem: "Your RPCU account's email address is not verified, so it can't be matched to an Ente account. Verify it, then try again.",
		})
		return
	case err != nil:
		s.log.Warn("sign-in failed", "error", ente.SafeError(err))
		s.render(w, http.StatusBadRequest, page{Title: "Sign-in failed", Problem: "The sign-in did not go through (it may have expired). Start again."})
		return
	}
	sess := session{Subject: id.Subject, Email: normalize(id.Email), CSRF: rand.Text(), Expires: s.now().Add(sessionTTL)}
	if err := s.setSession(w, sess); err != nil {
		s.render(w, http.StatusInternalServerError, page{Title: "Something broke", Problem: "Something went wrong on our side."})
		return
	}
	// Always the page: nothing from the request picks where to go.
	http.Redirect(w, r, s.cfg.BasePath, http.StatusSeeOther)
}

// normalize is how Ente stores emails: trimmed, lower case.
func normalize(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// allow counts a link attempt and says whether the person may try now.
func (s *Server) allow(subject string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	recent := s.attempts[subject][:0]
	for _, t := range s.attempts[subject] {
		if now.Sub(t) < linkWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= linkAttempts {
		s.attempts[subject] = recent
		return false
	}
	s.attempts[subject] = append(recent, now)
	return true
}

// setPending keeps a login waiting for its code (nil drops it), wiping the
// key of the one it replaces and of any that expired.
func (s *Server) setPending(subject string, p *ente.Pending, perms store.Perms) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for sub, old := range s.pending {
		if sub == subject || now.After(old.expires) {
			old.login.Wipe()
			delete(s.pending, sub)
		}
	}
	if p != nil {
		s.pending[subject] = pending{login: p, perms: perms, expires: now.Add(pendingTTL)}
		// Wiped on time even if nobody comes back.
		time.AfterFunc(pendingTTL, p.Wipe)
	}
}

func (s *Server) getPending(subject string) (*ente.Pending, store.Perms) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[subject]
	if !ok || s.now().After(p.expires) {
		return nil, nil
	}
	return p.login, p.perms
}

func (s *Server) hasPending(subject string) bool { p, _ := s.getPending(subject); return p != nil }

// formPerms reads the ticked permission boxes.
func formPerms(r *http.Request) store.Perms {
	var ps []store.Perm
	for _, v := range r.PostForm["perm"] {
		ps = append(ps, store.Perm(v))
	}
	return store.NewPerms(ps...)
}

// The answers to failed connections, in plain words.
var linkProblems = map[error]string{
	ente.ErrNoAccount:     "No Ente account uses this email. Create your account on photos.rpcu.io first, signing in with the same RPCU account.",
	ente.ErrWrongPassword: "That master password is wrong.",
	ente.ErrEmailMFA:      "Your Ente account confirms every login by email, which the bridge can't do. Turn that off in Ente's settings (or use an authenticator app instead), then connect.",
	ente.ErrPasskey:       "Your Ente account uses a passkey as second factor, which the bridge can't use. Add an authenticator app in Ente's settings, then connect.",
	ente.ErrWrongTOTP:     "That code is wrong or expired. Enter the current code from your authenticator app.",
	ente.ErrUnsupportedKDF: "This account's password settings are not supported by the bridge (they would need more memory than it has). " +
		"Nothing was changed.",
}

// throttled starts a login attempt: the rate limit and one key derivation
// at a time. It returns a context and a release function, or a nil context
// (the answer is written).
func (s *Server) throttled(w http.ResponseWriter, r *http.Request, sess session) (context.Context, func()) {
	if !s.allow(sess.Subject) {
		s.show(w, r, sess, page{Problem: "Too many attempts. Wait 15 minutes, then try again."})
		return nil, nil
	}
	// Wait a little for the one login slot, well within the page's
	// 30-second write timeout, then say so plainly.
	wait := time.NewTimer(argonWait)
	defer wait.Stop()
	select {
	case s.argon <- struct{}{}:
	case <-wait.C:
		s.show(w, r, sess, page{Problem: "The bridge is busy connecting someone else. Try again in a minute."})
		return nil, nil
	case <-r.Context().Done():
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	return ctx, func() { <-s.argon; cancel() }
}

func (s *Server) link(w http.ResponseWriter, r *http.Request, sess session) {
	password := r.PostForm.Get("password")
	perms := formPerms(r)
	if password == "" {
		s.show(w, r, sess, page{Problem: "Enter your Ente master password.", Choose: perms})
		return
	}
	ctx, release := s.throttled(w, r, sess)
	if ctx == nil {
		return
	}
	defer release()
	s.setPending(sess.Subject, nil, nil)
	// Always the verified RPCU email: nobody can connect someone else's account.
	secrets, p, err := s.linker.Login(ctx, sess.Email, password)
	if errors.Is(err, ente.ErrNeedTOTP) && p != nil {
		s.setPending(sess.Subject, p, perms)
		s.show(w, r, sess, page{})
		return
	}
	s.finish(ctx, w, r, sess, secrets, perms, err)
}

func (s *Server) linkCode(w http.ResponseWriter, r *http.Request, sess session) {
	p, perms := s.getPending(sess.Subject)
	if p == nil {
		s.show(w, r, sess, page{Problem: "The code step expired. Enter your master password again."})
		return
	}
	code := strings.TrimSpace(r.PostForm.Get("code"))
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		s.show(w, r, sess, page{Problem: "Enter the 6-digit code from your authenticator app."})
		return
	}
	ctx, release := s.throttled(w, r, sess)
	if ctx == nil {
		return
	}
	defer release()
	secrets, err := s.linker.CompleteTOTP(ctx, p, code)
	if !errors.Is(err, ente.ErrWrongTOTP) {
		s.setPending(sess.Subject, nil, nil)
	}
	s.finish(ctx, w, r, sess, secrets, perms, err)
}

func (s *Server) linkCancel(w http.ResponseWriter, r *http.Request, sess session) {
	s.setPending(sess.Subject, nil, nil)
	s.show(w, r, sess, page{})
}

// finish saves a successful connection (with a new key) or explains why it
// failed.
func (s *Server) finish(ctx context.Context, w http.ResponseWriter, r *http.Request, sess session, secrets ente.Secrets, perms store.Perms, err error) {
	if err != nil {
		for known, text := range linkProblems {
			if errors.Is(err, known) {
				s.log.Info("link refused", "sub", sess.Subject, "reason", known.Error())
				s.show(w, r, sess, page{Problem: text, Choose: perms})
				return
			}
		}
		s.log.Warn("link failed", "sub", sess.Subject, "error", ente.SafeError(err))
		s.show(w, r, sess, page{Problem: "Ente can't be reached right now. Try again in a minute."})
		return
	}
	old, err := s.store.Get(ctx, sess.Subject)
	// Every connection makes a new key: the secrets are locked with it, and
	// nothing else can open them, so an old key can't be kept.
	key := store.NewKey()
	if err == nil {
		err = s.store.Save(ctx, sess.Subject, sess.Email, secrets, key, perms)
	}
	if err != nil {
		s.log.Warn("saving link", "error", ente.SafeError(err))
		s.logout(ctx, sess.Subject, secrets)
		s.show(w, r, sess, page{Problem: "The connection could not be saved. Try again in a minute."})
		return
	}
	s.act.Forget(sess.Subject)
	// The old session can be ended only if its keys are in memory (an app
	// used the old key in the last hour); otherwise its token is locked
	// with a key that no longer exists.
	// Put drops the old library first, so no new request uses it.
	prev := s.libs.Use(sess.Subject)
	// Start reading the library now, so the first app request is quick.
	lib := s.libs.Put(sess.Subject, store.KeyHash(key), secrets, perms.String())
	if prev != nil {
		s.logout(ctx, sess.Subject, prev.Secrets())
		s.libs.Release(sess.Subject, prev)
	}
	go func() {
		defer s.libs.Release(sess.Subject, lib)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := lib.Fresh(ctx); err != nil {
			s.log.Warn("first sync failed", "sub", sess.Subject, "error", ente.SafeError(err))
		}
	}()
	s.log.Info("linked", "sub", sess.Subject)
	notice := "Your Ente account is connected."
	if old != nil {
		notice = "Connected again with a new key: put it in your apps (the old one stopped working)."
	}
	s.show(w, r, sess, page{APIKey: key, Notice: notice})
}

// newKey asks for the master password again: a new key means locking the
// Ente secrets again, and only the password (or the old key) can open them.
func (s *Server) newKey(w http.ResponseWriter, r *http.Request, sess session) {
	p := page{Rekey: true}
	if link, err := s.store.Get(r.Context(), sess.Subject); err == nil && link != nil {
		p.Choose = link.Effective()
	}
	s.show(w, r, sess, p)
}

// narrow takes permissions away from the key at once; adding one needs a
// new key (the password), since the granted set is locked with the secrets.
func (s *Server) narrow(w http.ResponseWriter, r *http.Request, sess session) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	want := formPerms(r)
	link, err := s.store.Get(ctx, sess.Subject)
	switch {
	case err == nil && (link == nil || link.Broken):
		s.show(w, r, sess, page{})
		return
	case err == nil && !want.Within(link.Effective()):
		s.show(w, r, sess, page{Problem: "Adding a permission needs a new key: RPCU can't re-lock your keys without your password."})
		return
	case err == nil:
		err = s.store.Narrow(ctx, sess.Subject, link.KeyHash, want)
	}
	if errors.Is(err, store.ErrKeyChanged) {
		s.show(w, r, sess, page{Problem: "Your key just changed: check its permissions again."})
		return
	}
	if err != nil {
		s.log.Warn("narrowing permissions", "error", ente.SafeError(err))
		s.show(w, r, sess, page{Problem: "The permissions could not be saved. Try again in a minute."})
		return
	}
	s.log.Info("permissions narrowed", "sub", sess.Subject)
	s.show(w, r, sess, page{Notice: "Saved: the key's permissions changed at once."})
}

func (s *Server) unlink(w http.ResponseWriter, r *http.Request, sess session) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	link, err := s.store.Get(ctx, sess.Subject)
	if err == nil {
		err = s.store.Delete(ctx, sess.Subject)
	}
	if err != nil {
		s.log.Warn("unlink", "error", ente.SafeError(err))
		s.show(w, r, sess, page{Problem: "The connection could not be removed. Try again in a minute."})
		return
	}
	s.setPending(sess.Subject, nil, nil)
	s.act.Forget(sess.Subject)
	notice := "Disconnected: the bridge forgot your locked keys and your API key. " +
		"Its Ente session can't be unlocked by anyone anymore; you can also end it in RPCU Photos (Settings → Active sessions)."
	// Forget refuses new requests at once; the keys are wiped once the
	// logout (and any request still running) is done.
	lib := s.libs.Use(sess.Subject)
	s.libs.Forget(sess.Subject)
	if lib != nil {
		if link != nil {
			s.logout(ctx, sess.Subject, lib.Secrets())
			notice = "Disconnected: the bridge ended its Ente session and forgot your keys and your API key."
		}
		s.libs.Release(sess.Subject, lib)
	}
	s.log.Info("unlinked", "sub", sess.Subject)
	s.show(w, r, sess, page{Notice: notice})
}

// logout ends a link's Ente session; a failure only leaves a session that
// the person can end from Ente's settings.
func (s *Server) logout(ctx context.Context, subject string, secrets ente.Secrets) {
	if err := s.linker.Logout(ctx, secrets); err != nil {
		s.log.Warn("ente logout failed", "sub", subject, "error", ente.SafeError(err))
	}
}
