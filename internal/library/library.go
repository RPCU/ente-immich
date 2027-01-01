// Package library keeps each linked person's photo list in memory, kept up to
// date from museum with incremental diffs. Decrypted keys live only here.
//
// Every lookup goes through the person's own list: a photo or album they
// can't see in Ente is "not found", whoever else has it.
package library

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
)

// MaxAge is how old the list may be before a request refreshes it.
const MaxAge = 5 * time.Minute

// ErrNotFound means the person has no such photo or album (or may not see it).
var ErrNotFound = errors.New("not found")

// Museum is what a library needs from Ente. *ente.Client is the real one.
type Museum interface {
	Collections(ctx context.Context, s ente.Secrets, sinceTime int64) ([]ente.Collection, error)
	Diff(ctx context.Context, s ente.Secrets, collectionID, sinceTime int64) ([]ente.File, bool, error)
	Thumbnail(ctx context.Context, s ente.Secrets, fileID int64) ([]byte, error)
	FileURL(ctx context.Context, s ente.Secrets, fileID int64) (string, error)
	Open(ctx context.Context, signedURL string, start, end int64) (io.ReadCloser, int64, error)
	Writer
}

type album struct {
	ente.Album
	// since is the newest file change seen in this album (microseconds).
	since int64
}

type entry struct {
	photo ente.Photo
	in    map[int64]bool
}

// Library is one person's photos: their own, and those of albums shared
// with them.
type Library struct {
	museum  Museum
	secrets ente.Secrets
	now     func() time.Time

	// writeMu makes one write at a time (so two can't both create the
	// favorites collection); syncMu one sync at a time; mu guards the state
	// below.
	writeMu  sync.Mutex
	syncMu   sync.Mutex
	mu       sync.RWMutex
	albums   map[int64]*album
	files    map[int64]*entry
	since    int64
	lastSync time.Time
	// infos summarises each album, computed once per sync.
	infos map[int64]AlbumInfo
	// lifeMu guards inUse (requests using the library); dropped is set
	// once it leaves the registry: no new use or write, keys wiped when
	// the last use ends.
	// grant is set once, before the library is shared.
	grant   string
	lifeMu  sync.Mutex
	inUse   int
	dropped atomic.Bool

	macs macCache
}

func newLibrary(m Museum, s ente.Secrets, now func() time.Time) *Library {
	return &Library{museum: m, secrets: s, now: now, albums: map[int64]*album{}, files: map[int64]*entry{}, macs: macCache{files: map[int64][][]byte{}}}
}

// UserID is the Ente account's id.
func (l *Library) UserID() int64 { return l.secrets.UserID }

// Fresh makes sure the list is at most MaxAge old.
func (l *Library) Fresh(ctx context.Context) error {
	if l.fresh() {
		return nil
	}
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	if l.fresh() {
		return nil // another request synced meanwhile
	}
	return l.sync(ctx)
}

// ErrWiped means the library was dropped while a request used it.
var ErrWiped = errors.New("the library was dropped")

func (l *Library) fresh() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return !l.lastSync.IsZero() && l.now().Sub(l.lastSync) < MaxAge
}

// sync fetches what changed since the last sync. It works on copies and
// swaps them in at the end, so a failed sync changes nothing.
func (l *Library) sync(ctx context.Context) error {
	if l.dropped.Load() {
		return ErrWiped
	}
	l.mu.RLock()
	albums := make(map[int64]*album, len(l.albums))
	for id, a := range l.albums {
		c := *a
		albums[id] = &c
	}
	files := make(map[int64]*entry, len(l.files))
	for id, e := range l.files {
		in := make(map[int64]bool, len(e.in))
		for k, v := range e.in {
			in[k] = v
		}
		files[id] = &entry{photo: e.photo, in: in}
	}
	since := l.since
	l.mu.RUnlock()

	cols, err := l.museum.Collections(ctx, l.secrets, since)
	if err != nil {
		return err
	}
	for _, c := range cols {
		since = max(since, c.UpdationTime)
		if c.IsDeleted {
			delete(albums, c.ID)
			for id, e := range files {
				delete(e.in, c.ID)
				if len(e.in) == 0 {
					delete(files, id)
				}
			}
			continue
		}
		a, err := ente.DecryptCollection(l.secrets, c)
		if err != nil {
			return err
		}
		next := &album{Album: a}
		if old := albums[c.ID]; old != nil {
			next.since = old.since
		}
		albums[c.ID] = next
	}
	for _, a := range albums {
		if a.since != 0 && a.since >= a.Updated {
			continue // nothing new in this album
		}
		if err := l.syncAlbum(ctx, a, files); err != nil {
			return err
		}
	}
	l.mu.Lock()
	l.albums, l.files, l.since, l.lastSync = albums, files, since, l.now()
	l.infos = l.summarise()
	l.mu.Unlock()
	return nil
}

func (l *Library) syncAlbum(ctx context.Context, a *album, files map[int64]*entry) error {
	for {
		page, more, err := l.museum.Diff(ctx, l.secrets, a.ID, a.since)
		if err != nil {
			return err
		}
		for _, f := range page {
			a.since = max(a.since, f.UpdationTime)
			if f.Removed() {
				if e := files[f.ID]; e != nil {
					delete(e.in, a.ID)
					if len(e.in) == 0 {
						delete(files, f.ID)
					}
				}
				continue
			}
			p, err := ente.DecryptFile(a.Album, f)
			if err != nil {
				return err
			}
			e := files[f.ID]
			if e == nil {
				e = &entry{in: map[int64]bool{}}
				files[f.ID] = e
			}
			// Each album has its own copy; the latest change dates the file.
			p.Updated = max(p.Updated, e.photo.Updated)
			e.photo = p
			e.in[a.ID] = true
		}
		if !more || len(page) == 0 {
			a.since = max(a.since, a.Updated)
			return nil
		}
	}
}

// Item is a photo as Immich shows it.
type Item struct {
	ente.Photo
	// Archived is set when the photo or all its albums are archived.
	Archived bool
	// Favorite is set when the photo is in the person's favorites.
	Favorite bool
	// Mine says the person owns the photo (else it is in an album shared
	// with them).
	Mine bool
}

// LocalTime is when the photo was taken on the clock where it was taken,
// as a UTC time (Immich's localDateTime); Taken when Ente doesn't know it.
func (it Item) LocalTime() time.Time {
	if len(it.Local) >= 19 {
		if t, err := time.Parse("2006-01-02T15:04:05", it.Local[:19]); err == nil {
			return t
		}
	}
	return it.Taken
}

// Query selects photos. Zero values select everything.
type Query struct {
	// After and Before bound Taken, both included.
	After, Before time.Time
	Archived      *bool
	Favorite      *bool
	// Video: nil for both, else only videos or only images.
	Video *bool
	// AlbumIDs searches those albums (shared ones included) instead of the
	// person's own timeline. An album the person can't see matches nothing.
	AlbumIDs []int64
	// Name is a piece of the file name (case ignored).
	Name string
	// ID selects one photo.
	ID int64
	// Located keeps only photos with a location.
	Located bool
	Desc    bool
}

// Search returns the photos matching q, sorted by time (then ID). Hidden
// photos and photos only in hidden albums never show; without AlbumIDs only
// the person's own photos do (like Immich's timeline).
func (l *Library) Search(q Query) []Item {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []Item
	name := strings.ToLower(q.Name)
	q.AlbumIDs = slices.Compact(slices.Sorted(slices.Values(q.AlbumIDs)))
	for _, e := range l.files {
		if q.ID != 0 && e.photo.ID != q.ID {
			continue
		}
		item, ok := l.visible(e)
		if !ok || !l.matchesAlbums(e, item, q.AlbumIDs) {
			continue
		}
		switch {
		case !q.After.IsZero() && item.Taken.Before(q.After), !q.Before.IsZero() && item.Taken.After(q.Before),
			q.Archived != nil && item.Archived != *q.Archived,
			q.Favorite != nil && item.Favorite != *q.Favorite,
			q.Video != nil && item.Video() != *q.Video,
			name != "" && !strings.Contains(strings.ToLower(item.Name), name),
			q.Located && item.Lat == nil:
			continue
		}
		out = append(out, item)
	}
	sortItems(out, q.Desc)
	return out
}

func sortItems(items []Item, desc bool) {
	slices.SortFunc(items, func(a, b Item) int {
		if c := a.Taken.Compare(b.Taken); c != 0 {
			if desc {
				return -c
			}
			return c
		}
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
}

// matchesAlbums says whether the photo belongs to the search (must hold mu).
func (l *Library) matchesAlbums(e *entry, item Item, ids []int64) bool {
	if len(ids) == 0 {
		return item.Mine
	}
	for _, id := range ids {
		if a := l.albums[id]; a != nil && a.IsAlbum() && e.in[id] {
			return true
		}
	}
	return false
}

// visible reports how a photo shows, if the person may see it (must hold mu).
func (l *Library) visible(e *entry) (Item, bool) {
	mine := e.photo.OwnerID == l.secrets.UserID
	if mine && e.photo.Hidden {
		return Item{}, false
	}
	shown, allArchived, favorite := false, true, false
	for id := range e.in {
		a := l.albums[id]
		if a == nil || a.Hidden {
			continue
		}
		shown = true
		allArchived = allArchived && a.Archived
		favorite = favorite || (a.Type == ente.TypeFavorites && a.Owned(l.secrets.UserID))
	}
	if !shown {
		return Item{}, false
	}
	return Item{Photo: e.photo, Archived: (mine && e.photo.Archived) || allArchived, Favorite: favorite, Mine: mine}, true
}

// Photo returns one photo the person may see.
func (l *Library) Photo(id int64) (Item, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if e := l.files[id]; e != nil {
		if item, ok := l.visible(e); ok {
			return item, nil
		}
	}
	return Item{}, ErrNotFound
}

// AlbumInfo is an album with what Immich shows of it.
type AlbumInfo struct {
	ente.Album
	Count int
	// Cover is the newest photo's id (0 when empty).
	Cover int64
	// Start and End are the oldest and newest photo's times.
	Start, End time.Time
	// Shared says others see the album too (shared with or by the person).
	Shared bool
	Mine   bool
}

// Albums lists the albums the person made (shared false) or those shared
// with them (shared true), newest change first. Favorites, uncategorized and
// hidden collections are not albums.
func (l *Library) Albums(shared bool) []AlbumInfo {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var out []AlbumInfo
	for _, a := range l.albums {
		if !a.IsAlbum() || a.Owned(l.secrets.UserID) == shared {
			continue
		}
		out = append(out, l.infos[a.ID])
	}
	slices.SortFunc(out, func(a, b AlbumInfo) int {
		if a.Updated != b.Updated {
			return int(b.Updated - a.Updated)
		}
		return int(a.ID - b.ID)
	})
	return out
}

// Album returns one album the person may see, with its photos (oldest first).
func (l *Library) Album(id int64) (AlbumInfo, []Item, error) {
	l.mu.RLock()
	a := l.albums[id]
	if a == nil || !a.IsAlbum() {
		l.mu.RUnlock()
		return AlbumInfo{}, nil, ErrNotFound
	}
	info := l.infos[a.ID]
	l.mu.RUnlock()
	return info, l.Search(Query{AlbumIDs: []int64{id}}), nil
}

// summarise counts each album's visible photos, its cover and dates, in
// one pass over the files (must hold mu for writing).
func (l *Library) summarise() map[int64]AlbumInfo {
	infos := make(map[int64]AlbumInfo, len(l.albums))
	for id, a := range l.albums {
		info := AlbumInfo{Album: a.Album, Mine: a.Owned(l.secrets.UserID)}
		info.Shared = !info.Mine || len(a.Sharees) > 0
		infos[id] = info
	}
	for _, e := range l.files {
		item, ok := l.visible(e)
		if !ok {
			continue
		}
		for id := range e.in {
			info, ok := infos[id]
			if !ok {
				continue
			}
			info.Count++
			if info.Start.IsZero() || item.Taken.Before(info.Start) {
				info.Start = item.Taken
			}
			if item.Taken.After(info.End) || (item.Taken.Equal(info.End) && item.ID > info.Cover) {
				info.End, info.Cover = item.Taken, item.ID
			}
			infos[id] = info
		}
	}
	return infos
}

// AlbumsOf lists the albums holding a photo the person may see.
func (l *Library) AlbumsOf(id int64) map[int64]bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := map[int64]bool{}
	if e := l.files[id]; e != nil {
		if _, ok := l.visible(e); ok {
			for a := range e.in {
				if al := l.albums[a]; al != nil && al.IsAlbum() {
					out[a] = true
				}
			}
		}
	}
	return out
}

// Stats is what the setup page shows about a library.
type Stats struct {
	Photos   int
	LastSync time.Time
}

// Stats counts the person's own visible photos.
func (l *Library) Stats() Stats {
	l.mu.RLock()
	defer l.mu.RUnlock()
	s := Stats{LastSync: l.lastSync}
	for _, e := range l.files {
		if item, ok := l.visible(e); ok && item.Mine {
			s.Photos++
		}
	}
	return s
}

// IdleTTL is how long a library (and the Ente secrets it holds) stays in
// memory after its last request.
const IdleTTL = time.Hour

// ErrStale means the link changed (Disconnect, New key) while its secrets
// were being opened: the opened copy is wiped, not kept.
var ErrStale = errors.New("the link changed while it was opened")

// Registry holds the libraries of people whose apps used their key in the
// last IdleTTL, by Zitadel subject. Secrets are opened with the API key on
// the first request (the server can't open them at rest), so nothing here
// runs without a request: a library is refreshed only by requests, and
// dropped after IdleTTL without any (Sweep), on Disconnect and on New key
// (Forget, Put). A dropped library takes no new request and no write; its
// keys are zeroed as soon as the requests using it end.
type Registry struct {
	museum Museum
	now    func() time.Time

	mu   sync.Mutex
	libs map[string]*cached
	// gen counts, per subject, the changes that make an opened copy stale
	// (Forget, ForgetKey, Put).
	gen map[string]uint64
}

type cached struct {
	lib     *Library
	keyHash []byte
	used    time.Time
}

// NewRegistry makes an empty registry.
func NewRegistry(m Museum) *Registry {
	return &Registry{museum: m, now: time.Now, libs: map[string]*cached{}, gen: map[string]uint64{}}
}

// SetClock replaces the registry's clock (tests).
func (r *Registry) SetClock(now func() time.Time) { r.now = now }

// Get returns the person's library for the key with this hash, in use until
// Release, opening the secrets with unlock when it isn't in memory (or was
// made with another key). If the link changed while unlock ran, the opened
// secrets are wiped and Get returns ErrStale. unlock also returns a grant
// (what the opened secrets were verified for), kept with the library.
func (r *Registry) Get(subject string, keyHash []byte, unlock func() (ente.Secrets, string, error)) (*Library, error) {
	r.mu.Lock()
	if l := r.hit(subject, keyHash); l != nil {
		r.mu.Unlock()
		return l, nil
	}
	gen := r.gen[subject]
	r.mu.Unlock()
	s, grant, err := unlock()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if l := r.hit(subject, keyHash); l != nil {
		wipeSecrets(s) // another request of the same key opened it first
		return l, nil
	}
	if r.gen[subject] != gen {
		wipeSecrets(s)
		return nil, ErrStale
	}
	if c := r.libs[subject]; c != nil {
		c.lib.drop()
	}
	l := newLibrary(r.museum, s, r.now)
	l.grant = grant
	l.acquire()
	r.libs[subject] = &cached{lib: l, keyHash: append([]byte(nil), keyHash...), used: r.now()}
	return l, nil
}

// hit returns the cached library of this key, acquired (holding r.mu).
func (r *Registry) hit(subject string, keyHash []byte) *Library {
	if c := r.libs[subject]; c != nil && string(c.keyHash) == string(keyHash) && c.lib.acquire() {
		c.used = r.now()
		return c.lib
	}
	return nil
}

// Release ends a use of a library from Get or Use; the idle hour starts
// again from now.
func (r *Registry) Release(subject string, l *Library) {
	r.mu.Lock()
	if c := r.libs[subject]; c != nil && c.lib == l {
		c.used = r.now()
	}
	r.mu.Unlock()
	l.release()
}

// Put keeps a library made with these secrets for the key with this hash
// (after connecting: the secrets are in memory already), in use until
// Release, dropping any other. It makes copies being opened stale.
func (r *Registry) Put(subject string, keyHash []byte, s ente.Secrets, grant string) *Library {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen[subject]++
	if c := r.libs[subject]; c != nil {
		c.lib.drop()
	}
	l := newLibrary(r.museum, s, r.now)
	l.grant = grant
	l.acquire()
	r.libs[subject] = &cached{lib: l, keyHash: append([]byte(nil), keyHash...), used: r.now()}
	return l
}

// Grant is what the library's secrets were verified for when opened.
func (l *Library) Grant() string { return l.grant }

// Peek returns the person's library if it is in memory, else nil (for
// its stats only: use Use to call museum with it).
func (r *Registry) Peek(subject string) *Library {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.libs[subject]; c != nil {
		return c.lib
	}
	return nil
}

// Use returns the person's library in use until Release, or nil.
func (r *Registry) Use(subject string) *Library {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.libs[subject]; c != nil && c.lib.acquire() {
		return c.lib
	}
	return nil
}

// Forget drops the person's library (Disconnect, New key, an expired key).
func (r *Registry) Forget(subject string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen[subject]++
	if c := r.libs[subject]; c != nil {
		c.lib.drop()
		delete(r.libs, subject)
	}
}

// ForgetKey is Forget, only if the library was opened with the key of
// this hash (a replaced key's failure must not drop the new one's).
func (r *Registry) ForgetKey(subject string, keyHash []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.libs[subject]; c != nil && string(c.keyHash) == string(keyHash) {
		r.gen[subject]++
		c.lib.drop()
		delete(r.libs, subject)
	}
}

// Sweep drops the libraries unused for IdleTTL and not in use; it returns
// how many.
func (r *Registry) Sweep() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for subject, c := range r.libs {
		if r.now().Sub(c.used) >= IdleTTL && c.lib.idle() {
			c.lib.drop()
			delete(r.libs, subject)
			n++
		}
	}
	return n
}

// Run sweeps every minute until ctx ends.
func (r *Registry) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.Sweep()
		}
	}
}

// Secrets returns the library's Ente secrets (to log the session out; hold
// the library with Use).
func (l *Library) Secrets() ente.Secrets { return l.secrets }

// acquire counts a use, unless the library was dropped.
func (l *Library) acquire() bool {
	l.lifeMu.Lock()
	defer l.lifeMu.Unlock()
	if l.dropped.Load() {
		return false
	}
	l.inUse++
	return true
}

// release ends a use; the last use of a dropped library wipes it.
func (l *Library) release() {
	l.lifeMu.Lock()
	l.inUse--
	last := l.inUse == 0 && l.dropped.Load()
	l.lifeMu.Unlock()
	if last {
		l.wipe()
	}
}

func (l *Library) idle() bool {
	l.lifeMu.Lock()
	defer l.lifeMu.Unlock()
	return l.inUse == 0
}

// drop refuses new uses and writes at once, and wipes the keys now or when
// the last use ends (so a running request never sees zeroed keys).
func (l *Library) drop() {
	l.lifeMu.Lock()
	first := !l.dropped.Swap(true)
	now := first && l.inUse == 0
	l.lifeMu.Unlock()
	if now {
		l.wipe()
	}
}

// wipe zeroes the library's keys and drops its list. Best effort: Go may
// have copied key bytes (decryption buffers, the garbage collector).
func (l *Library) wipe() {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	wipeSecrets(l.secrets)
	for _, a := range l.albums {
		zero(a.Key)
	}
	for _, e := range l.files {
		zero(e.photo.Key)
	}
	l.albums, l.files, l.infos = map[int64]*album{}, map[int64]*entry{}, nil
	l.lastSync = time.Time{}
	l.macs.mu.Lock()
	l.macs.files = map[int64][][]byte{}
	l.macs.mu.Unlock()
}

// Dropped says the library was dropped: an error then is ErrWiped's
// business, never the link's.
func (l *Library) Dropped() bool { return l.dropped.Load() }

func wipeSecrets(s ente.Secrets) {
	zero(s.Token)
	zero(s.MasterKey)
	zero(s.SecretKey)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
