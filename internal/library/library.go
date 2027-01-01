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

func (l *Library) fresh() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return !l.lastSync.IsZero() && l.now().Sub(l.lastSync) < MaxAge
}

// sync fetches what changed since the last sync. It works on copies and
// swaps them in at the end, so a failed sync changes nothing.
func (l *Library) sync(ctx context.Context) error {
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

// Registry holds the libraries of linked people, by Zitadel subject.
type Registry struct {
	museum Museum
	now    func() time.Time

	mu   sync.Mutex
	libs map[string]*Library
}

// NewRegistry makes an empty registry.
func NewRegistry(m Museum) *Registry {
	return &Registry{museum: m, now: time.Now, libs: map[string]*Library{}}
}

// Get returns the person's library, made with these secrets if new. A new
// token (relink) starts a new library.
func (r *Registry) Get(subject string, s ente.Secrets) *Library {
	r.mu.Lock()
	defer r.mu.Unlock()
	if l := r.libs[subject]; l != nil && string(l.secrets.Token) == string(s.Token) {
		return l
	}
	l := newLibrary(r.museum, s, r.now)
	r.libs[subject] = l
	return l
}

// Peek returns the person's library if it is in memory, else nil.
func (r *Registry) Peek(subject string) *Library {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.libs[subject]
}

// Forget drops the person's library and its keys (unlink, relink).
func (r *Registry) Forget(subject string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.libs, subject)
}
