// Package immich answers the read-only part of Immich's API from a person's
// Ente photos, for Dawarich, TREK, photo frames and other Immich clients.
// It never writes to Ente: every write answers 403.
//
// One file per endpoint family (search.go, assets.go, albums.go, …), all
// answering with the types of mapping.go. See AGENTS.md, "Adding an endpoint".
package immich

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/library"
	"github.com/RPCU/ente-immich/internal/store"
)

// Limits of the public API.
const (
	// MaxPageSize is the most items one search page returns.
	MaxPageSize = 1000
	// maxBody bounds a request body (search filters are small).
	maxBody = 64 << 10
	// failedAuthLimit wrong keys per client per minute, then 429.
	failedAuthLimit = 10
	// keyRequestLimit requests per key per minute, then 429: a map or
	// timeline loads dozens of thumbnails at once, so it is generous.
	keyRequestLimit = 1200
)

// API is the Immich-compatible API.
type API struct {
	log   *slog.Logger
	store store.Store
	libs  *library.Registry
	now   func() time.Time

	failed   *limiter
	requests *limiter
}

// New makes the API.
func New(log *slog.Logger, s store.Store, libs *library.Registry) *API {
	return &API{
		log: log, store: s, libs: libs, now: time.Now,
		failed:   newLimiter(failedAuthLimit, time.Minute),
		requests: newLimiter(keyRequestLimit, time.Minute),
	}
}

// Handler routes the requests. Only /api/* and /healthz exist on this port.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// Public: Immich clients call these before they have a key.
	mux.HandleFunc("GET /api/server/ping", a.ping)
	mux.HandleFunc("GET /api/server/version", a.version)
	mux.HandleFunc("GET /api/server/features", a.features)
	mux.HandleFunc("GET /api/server/config", a.serverConfig)
	mux.HandleFunc("GET /api/server/media-types", a.mediaTypes)

	authed := map[string]handler{
		"GET /api/server/about":               a.about,
		"GET /api/users/me":                   a.me,
		"POST /api/search/metadata":           a.searchMetadata,
		"POST /api/search/random":             a.searchRandom,
		"GET /api/timeline/buckets":           a.timeBuckets,
		"GET /api/timeline/bucket":            a.timeBucket,
		"GET /api/assets/{id}":                a.asset,
		"GET /api/assets/{id}/thumbnail":      a.thumbnail,
		"GET /api/assets/{id}/original":       a.original,
		"GET /api/assets/{id}/video/playback": a.playback,
		"GET /api/albums":                     a.albums,
		"GET /api/albums/statistics":          a.albumStatistics,
		"GET /api/albums/{id}":                a.album,
		"GET /api/map/markers":                a.mapMarkers,
		"GET /api/people":                     a.people,
	}
	for pattern, h := range authed {
		mux.HandleFunc(pattern, a.authed(h))
	}
	// Anything else under /api: writes are refused, unknown reads are 404.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			writeJSON(w, http.StatusNotFound, message("Not found"))
			return
		}
		writeJSON(w, http.StatusForbidden, message("read-only bridge"))
	})
	return a.logged(apiHeaders(mux))
}

// apiHeaders: no CORS (server-to-server), nothing sniffed or framed, and
// JSON never cached (media handlers set their own private caching).
func apiHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// logged logs each request by route pattern: never the query (?key= may
// hold an API key) nor the raw path.
func (a *API) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := a.now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if r.Pattern == "GET /healthz" {
			return
		}
		a.log.Info("api", "method", r.Method, "route", r.Pattern, "status", sw.status, "ms", a.now().Sub(start).Milliseconds())
	})
}

func message(m string) map[string]string { return map[string]string{"message": m} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decode reads a JSON body (an empty body is fine).
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	err := json.NewDecoder(r.Body).Decode(v)
	if err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, message("Invalid body"))
		return false
	}
	return true
}

// caller is who is asking.
type caller struct {
	link *store.Link
	lib  *library.Library
}

type handler func(w http.ResponseWriter, r *http.Request, c caller)

// apiKey reads the key: x-api-key header, or ?key= / ?apiKey= (photo
// frames that can only set a URL).
func apiKey(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-Api-Key")); k != "" {
		return k
	}
	q := r.URL.Query()
	if k := q.Get("key"); k != "" {
		return k
	}
	return q.Get("apiKey")
}

// clientAddr is the client as the gateway saw it: the LAST X-Forwarded-For
// entry, the one the gateway appended. Earlier entries come from the client
// itself and can be anything, so they never pick the rate-limit bucket.
func clientAddr(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		last := xff[strings.LastIndex(xff, ",")+1:]
		if ip := net.ParseIP(strings.TrimSpace(last)); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

const relinkMessage = "Ente refused this link: connect your Ente account again on the bridge's page"

// authed finds the person from their API key and makes sure their list is
// fresh.
func (a *API) authed(next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client := clientAddr(r)
		if a.failed.blocked(client) {
			writeJSON(w, http.StatusTooManyRequests, message("Too many failed attempts, try again later"))
			return
		}
		key := apiKey(r)
		if key == "" {
			writeJSON(w, http.StatusUnauthorized, message("Authentication required"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		link, err := a.store.ByKey(ctx, key)
		if err != nil {
			a.log.Warn("reading links", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, message("The bridge's database can't be reached"))
			return
		}
		if link == nil {
			a.failed.add(client)
			writeJSON(w, http.StatusUnauthorized, message("Invalid API key"))
			return
		}
		if !a.requests.add(link.Subject) {
			writeJSON(w, http.StatusTooManyRequests, message("Too many requests, slow down"))
			return
		}
		if link.Broken {
			writeJSON(w, http.StatusUnauthorized, message(relinkMessage))
			return
		}
		lib := a.libs.Get(link.Subject, link.Secrets)
		if err := lib.Fresh(ctx); err != nil {
			a.failure(ctx, w, link, err)
			return
		}
		next(w, r.WithContext(ctx), caller{link: link, lib: lib})
	}
}

// failure answers an error: 404 for what the person can't see, 401 (and a
// broken link) when museum refused the token, 502 for the rest. Errors name
// an API path and status at most, never data.
func (a *API) failure(ctx context.Context, w http.ResponseWriter, link *store.Link, err error) {
	switch {
	case errors.Is(err, library.ErrNotFound):
		writeJSON(w, http.StatusNotFound, message("Not found"))
	case errors.Is(err, ente.ErrUnauthorized):
		a.log.Warn("ente refused the token", "sub", link.Subject)
		if err := a.store.MarkBroken(ctx, link.Subject); err != nil {
			a.log.Warn("marking link broken", "error", err)
		}
		a.libs.Forget(link.Subject)
		writeJSON(w, http.StatusUnauthorized, message(relinkMessage))
	default:
		a.log.Warn("ente failed", "sub", link.Subject, "error", err)
		writeJSON(w, http.StatusBadGateway, message("Ente can't be reached right now"))
	}
}

// limiter counts events per key in a sliding window.
type limiter struct {
	max    int
	window time.Duration
	now    func() time.Time

	mu     sync.Mutex
	events map[string][]time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, now: time.Now, events: map[string][]time.Time{}}
}

// recent drops old events of key (must hold mu).
func (l *limiter) recent(key string, now time.Time) []time.Time {
	kept := l.events[key][:0]
	for _, t := range l.events[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.events, key)
		return nil
	}
	l.events[key] = kept
	return kept
}

// blocked says key reached the limit.
func (l *limiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(key, l.now())) >= l.max
}

// add records an event and says whether it was within the limit.
func (l *limiter) add(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.events) > 100_000 {
		l.events = map[string][]time.Time{} // bound memory under a flood
	}
	r := l.recent(key, now)
	if len(r) >= l.max {
		return false
	}
	l.events[key] = append(r, now)
	return true
}
