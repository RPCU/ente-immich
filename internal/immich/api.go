// Package immich answers Immich's API from a person's Ente photos, for
// Dawarich, TREK, photo frames and other Immich clients: reading, and the
// writes Ente can do (upload, favourite, archive, edit, albums, trash).
// Deleting only ever moves photos to Ente's trash.
//
// One file per endpoint family (search.go, assets.go, albums.go, …), all
// answering with the types of mapping.go. See AGENTS.md, "Adding an endpoint".
package immich

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/RPCU/ente-immich/internal/activity"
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
	// keyInFlight requests at once per key, then 429 for that key only.
	keyInFlight = 8
	// invalidBudget wrong keys per second from everyone together; past it,
	// each wrong attempt is answered after a random delay of up to a
	// second (it slows a flood without locking anyone out).
	invalidBudget = 50
	// mediaSlots is how many in-memory media jobs (thumbnails, live photos)
	// run at once, and mediaWait how long a request waits for one.
	mediaSlots = 16
	mediaWait  = 10 * time.Second
	// authTimeout bounds the key lookup and the library refresh.
	authTimeout = 2 * time.Minute
)

// Options are the API's settings from the configuration.
type Options struct {
	// TrustedProxies are the peers whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix
	// UploadDir holds uploads while they are encrypted ("" for the
	// system's temporary directory).
	UploadDir string
	// Activity counts each key's use (nil: a tracker of its own).
	Activity *activity.Tracker
	// PageURL is the setup page, named when a key was switched off.
	PageURL string
}

// API is the Immich-compatible API.
type API struct {
	log   *slog.Logger
	store store.Store
	libs  *library.Registry
	now   func() time.Time

	trusted  []netip.Prefix
	failed   *limiter
	invalid  *limiter
	requests *limiter
	media    chan struct{}
	uploads  chan struct{}
	delay    func(context.Context)

	uploadDir string
	activity  *activity.Tracker
	pageURL   string
	// maxUpload is the largest file taken (library.MaxUpload; tests lower it).
	maxUpload int64

	inFlightMu sync.Mutex
	inFlight   map[string]int
	uploading  map[string]int
}

// New makes the API.
func New(log *slog.Logger, s store.Store, libs *library.Registry, o Options) *API {
	if o.Activity == nil {
		o.Activity = activity.New(nil)
	}
	return &API{
		log: log, store: s, libs: libs, now: time.Now, trusted: o.TrustedProxies,
		failed:    newLimiter(failedAuthLimit, time.Minute),
		invalid:   newLimiter(invalidBudget, time.Second),
		requests:  newLimiter(keyRequestLimit, time.Minute),
		media:     make(chan struct{}, mediaSlots),
		uploads:   make(chan struct{}, uploadSlots),
		uploadDir: o.UploadDir,
		activity:  o.Activity,
		pageURL:   o.PageURL,
		maxUpload: library.MaxUpload,
		inFlight:  map[string]int{},
		uploading: map[string]int{},
		delay: func(ctx context.Context) {
			select {
			case <-time.After(rand.N(time.Second)):
			case <-ctx.Done():
			}
		},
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

	authed := a.routes()
	for pattern, h := range authed {
		n, ok := routePerms[pattern]
		if !ok {
			panic("no permission for route " + pattern)
		}
		mux.HandleFunc(pattern, a.authed(n, h))
	}
	// Anything else under /api is not something the bridge does.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, message("Not supported by the Ente bridge"))
	})
	return a.logged(apiHeaders(mux))
}

// routes are the authenticated routes; each needs a routePerms entry.
func (a *API) routes() map[string]handler {
	return map[string]handler{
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
		"GET /api/api-keys/me":                a.apiKeyMe,
		// Writes (upload.go, edit.go, albumsw.go).
		"POST /api/assets":                   a.upload,
		"POST /api/assets/bulk-upload-check": a.bulkUploadCheck,
		"POST /api/assets/exist":             a.existing,
		"PUT /api/assets/{id}":               a.updateAsset,
		"PUT /api/assets":                    a.updateAssets,
		"DELETE /api/assets":                 a.deleteAssets,
		"POST /api/albums":                   a.createAlbum,
		"PATCH /api/albums/{id}":             a.updateAlbum,
		"DELETE /api/albums/{id}":            a.deleteAlbum,
		"PUT /api/albums/{id}/assets":        a.albumAssets,
		"DELETE /api/albums/{id}/assets":     a.albumAssets,
	}
}

// apiHeaders: no CORS (server-to-server), nothing sniffed or framed, and
// JSON never cached (media handlers set their own private caching).
func apiHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; sandbox; form-action 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// Uploads set their own, larger limit (upload.go).
		if r.Method != http.MethodPost || r.URL.Path != "/api/assets" {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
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

// immichError is Immich's error body, with a random correlation id (it
// links nothing: the bridge logs no request ids).
func immichError(status int, msg string) map[string]any {
	return map[string]any{"message": msg, "error": http.StatusText(status), "statusCode": status, "correlationId": fmt.Sprintf("%016x", rand.Uint64())}
}

// writeJSON writes v; an error made with message gets Immich 2.0's error
// shape ({message, error, statusCode, correlationId}, like its
// GlobalExceptionFilter).
func writeJSON(w http.ResponseWriter, status int, v any) {
	if m, ok := v.(map[string]string); ok && status >= 400 && len(m) == 1 && m["message"] != "" {
		v = immichError(status, m["message"])
	}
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
	// perms is what the key may do: the link's effective set, within
	// what its secrets were verified for.
	perms store.Perms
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

// clientAddr is who is asking: the connection's address, unless that is a
// trusted proxy (the gateway); then X-Forwarded-For is read from the right,
// skipping trusted proxies, and the first other address is the client.
// Entries further left come from the client and are never read.
func (a *API) clientAddr(r *http.Request) string {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	addr := peer.Addr().Unmap()
	if !a.isTrusted(addr) {
		return addr.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = hop.Unmap()
		if !a.isTrusted(addr) {
			break
		}
	}
	return addr.String()
}

func (a *API) isTrusted(addr netip.Addr) bool {
	for _, p := range a.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

const relinkMessage = "Ente refused this link: connect your Ente account again on the bridge's page"

// authed finds the person from their API key and makes sure their list is
// fresh. A valid key is looked up first and never slowed by others' wrong
// attempts; wrong keys are limited per client and delayed past a global
// budget.
func (a *API) authed(n need, next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := apiKey(r)
		if key == "" {
			writeJSON(w, http.StatusUnauthorized, message("Authentication required"))
			return
		}
		client := a.clientAddr(r)
		authCtx, cancel := context.WithTimeout(r.Context(), authTimeout)
		defer cancel()
		var link *store.Link
		var err error
		if store.ValidKey(key) {
			link, err = a.store.ByKey(authCtx, key)
		}
		if err != nil {
			a.log.Warn("reading links", "error", ente.SafeError(err))
			writeJSON(w, http.StatusServiceUnavailable, message("The bridge's database can't be reached"))
			return
		}
		if link == nil {
			if !a.failed.add(client) {
				writeJSON(w, http.StatusTooManyRequests, message("Too many failed attempts, try again later"))
				return
			}
			if !a.invalid.add("all") {
				a.delay(r.Context())
			}
			// A key switched off for lack of use says so (its tombstone
			// holds no secret), any other is just invalid.
			if at, err := a.store.ExpiredKey(authCtx, key); err == nil && at != nil {
				writeJSON(w, http.StatusUnauthorized, message(
					"This key was switched off after 90 days without use: reconnect at "+a.pageURL))
				return
			}
			writeJSON(w, http.StatusUnauthorized, message("Invalid API key"))
			return
		}
		if !a.requests.add(link.Subject) {
			writeJSON(w, http.StatusTooManyRequests, message("Too many requests, slow down"))
			return
		}
		if !a.enter(link.Subject) {
			writeJSON(w, http.StatusTooManyRequests, message("Too many requests at once, slow down"))
			return
		}
		defer a.leave(link.Subject)
		if link.Broken {
			writeJSON(w, http.StatusUnauthorized, message(relinkMessage))
			return
		}
		// Only this key opens the person's Ente secrets; they stay in
		// memory while the key is used (library.IdleTTL).
		if link.PermsTampered {
			a.log.Warn("permissions don't match their MAC: see only", "sub", link.Subject)
		}
		// Refused before the secrets are opened or museum is called.
		if !link.Effective().Has(n.perm) {
			forbidden(w, n)
			return
		}
		lib, err := a.libs.Get(link.Subject, link.KeyHash, func() (ente.Secrets, string, error) {
			s, err := a.store.Unlock(link, key) // fails if Granted was changed
			return s, link.Granted.String(), err
		})
		switch {
		case errors.Is(err, library.ErrStale):
			// Disconnect or New key happened while this request opened
			// the secrets: the key it carries no longer exists.
			writeJSON(w, http.StatusUnauthorized, message("Invalid API key"))
			return
		case err != nil:
			a.log.Warn("secrets don't open", "sub", link.Subject)
			writeJSON(w, http.StatusUnauthorized, message(relinkMessage))
			return
		}
		defer a.libs.Release(link.Subject, lib)
		// Never beyond what the secrets were verified for when opened.
		c := caller{link: link, lib: lib, perms: link.Effective().And(store.ParsePerms(lib.Grant()))}
		if !c.perms.Has(n.perm) {
			forbidden(w, n)
			return
		}
		if err := lib.Fresh(authCtx); err != nil {
			a.failure(authCtx, w, c, err)
			return
		}
		// The handler runs on the request's own context: a video may
		// stream for longer than the lookup was allowed.
		sw := &statusWriter{ResponseWriter: w}
		next(sw, r, c)
		if sw.status >= 200 && sw.status < 400 {
			a.activity.Record(link.Subject, link.KeyHash, kindOf(r), activity.Via(r.Header.Get("X-Forwarded-For")), r.UserAgent())
		}
	}
}

// kindOf says what a request did, for the activity counts.
func kindOf(r *http.Request) activity.Kind {
	switch {
	case r.Method == http.MethodGet || r.Method == http.MethodHead || strings.HasPrefix(r.URL.Path, "/api/search/") ||
		r.URL.Path == "/api/assets/bulk-upload-check" || r.URL.Path == "/api/assets/exist":
		return activity.Read
	case r.Method == http.MethodPost && r.URL.Path == "/api/assets":
		return activity.Upload
	case r.Method == http.MethodDelete && r.URL.Path == "/api/assets":
		return activity.Trash
	}
	return activity.Edit
}

// enter counts a request of the key in flight, refusing past keyInFlight.
func (a *API) enter(subject string) bool {
	a.inFlightMu.Lock()
	defer a.inFlightMu.Unlock()
	if a.inFlight[subject] >= keyInFlight {
		return false
	}
	a.inFlight[subject]++
	return true
}

func (a *API) leave(subject string) {
	a.inFlightMu.Lock()
	defer a.inFlightMu.Unlock()
	if a.inFlight[subject]--; a.inFlight[subject] <= 0 {
		delete(a.inFlight, subject)
	}
}

// mediaSlot waits for one of the in-memory media slots; release it after.
// false (and a 503 written) when none frees up in time.
func (a *API) mediaSlot(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	t := time.NewTimer(mediaWait)
	defer t.Stop()
	select {
	case a.media <- struct{}{}:
		return func() { <-a.media }, true
	case <-t.C:
	case <-r.Context().Done():
	}
	writeJSON(w, http.StatusServiceUnavailable, message("The bridge is busy, try again"))
	return nil, false
}

// failure answers an error: 404 for what the person can't see, 401 (and a
// broken link) when museum refused the token, 502 for the rest. Errors name
// an API path and status at most, never data.
func (a *API) failure(ctx context.Context, w http.ResponseWriter, c caller, err error) {
	link := c.link
	switch {
	case errors.Is(err, library.ErrNotFound):
		writeJSON(w, http.StatusNotFound, message("Not found"))
	case errors.Is(err, library.ErrWiped), errors.Is(err, ente.ErrUnauthorized) && c.lib.Dropped():
		// The library was dropped (Disconnect, New key) during the
		// request: nothing is wrong with the link, try again.
		writeJSON(w, http.StatusServiceUnavailable, message("The connection just changed: try again"))
	case errors.Is(err, ente.ErrUnauthorized):
		a.log.Warn("ente refused the token", "sub", link.Subject)
		if err := a.store.MarkBroken(ctx, link.Subject, link.KeyHash); err != nil {
			a.log.Warn("marking link broken", "error", ente.SafeError(err))
		}
		a.libs.ForgetKey(link.Subject, link.KeyHash)
		writeJSON(w, http.StatusUnauthorized, message(relinkMessage))
	default:
		a.log.Warn("ente failed", "sub", link.Subject, "error", ente.SafeError(err))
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
