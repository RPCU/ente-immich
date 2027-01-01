package library

// Changes to a person's Ente library, done the way Ente's web app does them
// (web/packages/new/photos/services/collection.ts and file.ts at commit
// d7115b1ee4e7a98908d029923ed864e3328ae2b9). Each write runs alone
// (writeMu) and ends with a sync, so the next read sees it.
//
// Nothing here deletes for good: deleting moves files to Ente's trash, and
// taking files out of an album moves the person's own files to another of
// their collections (Uncategorized at worst), never leaving them orphaned.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/entecrypto"
)

// ErrForbidden means the person may see it but not change it (someone
// else's photo or album).
var ErrForbidden = errors.New("not allowed")

// Writer is what writes need from museum. *ente.Client is the real one.
type Writer interface {
	UploadURL(ctx context.Context, s ente.Secrets, size int64, md5 string) (ente.UploadURL, error)
	Put(ctx context.Context, signedURL string, body io.Reader, size int64, md5 string) error
	CreateFile(ctx context.Context, s ente.Secrets, f ente.NewFile) (ente.File, error)
	UpdateMagicMetadata(ctx context.Context, s ente.Secrets, public bool, updates []ente.MagicUpdate) error
	Trash(ctx context.Context, s ente.Secrets, items []ente.TrashItem) error
	CreateCollection(ctx context.Context, s ente.Secrets, n ente.NewCollection) (ente.Collection, error)
	AddFiles(ctx context.Context, s ente.Secrets, collectionID int64, files []ente.CollectionFile) error
	MoveFiles(ctx context.Context, s ente.Secrets, from, to int64, files []ente.CollectionFile) error
	RemoveFiles(ctx context.Context, s ente.Secrets, collectionID int64, fileIDs []int64) error
	RenameCollection(ctx context.Context, s ente.Secrets, collectionID int64, encryptedName, nonce string) error
	UpdateCollectionPublicMagicMetadata(ctx context.Context, s ente.Secrets, collectionID int64, m ente.MagicMetadata) error
	DeleteEmptyCollection(ctx context.Context, s ente.Secrets, collectionID int64) error
}

// Names Ente's apps give the collections they make themselves.
const (
	uncategorizedName = "Uncategorized"
	favoritesName     = "Favorites"
)

// refresh syncs now, whatever the list's age (after a write).
// lockWrite takes writeMu, unless the library was dropped: then nothing
// reaches museum (ErrWiped).
func (l *Library) lockWrite() error {
	l.writeMu.Lock()
	if l.dropped.Load() {
		l.writeMu.Unlock()
		return ErrWiped
	}
	return nil
}

func (l *Library) refresh(ctx context.Context) error {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	return l.sync(ctx)
}

// own returns the entries of photos the person owns, in order: ErrNotFound
// if any is not visible to them, ErrForbidden if any is someone else's.
func (l *Library) own(ids []int64) ([]entry, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]entry, 0, len(ids))
	seen := map[int64]bool{}
	var forbidden bool
	for _, id := range ids {
		e := l.files[id]
		if e == nil {
			return nil, ErrNotFound
		}
		if _, ok := l.visible(e); !ok {
			return nil, ErrNotFound
		}
		if e.photo.OwnerID != l.secrets.UserID {
			forbidden = true
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, l.copyEntry(e))
		}
	}
	if forbidden {
		return nil, ErrForbidden
	}
	return out, nil
}

// copyEntry copies an entry, so it can be used without mu.
func (l *Library) copyEntry(e *entry) entry {
	in := make(map[int64]bool, len(e.in))
	for k, v := range e.in {
		in[k] = v
	}
	return entry{photo: e.photo, in: in}
}

// owned finds the person's own collection of a type (favorites,
// uncategorized), if any.
func (l *Library) owned(typ string) (ente.Album, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, a := range l.albums {
		if a.Type == typ && a.Owned(l.secrets.UserID) {
			return a.Album, true
		}
	}
	return ente.Album{}, false
}

func (l *Library) album(id int64) (ente.Album, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	a := l.albums[id]
	if a == nil {
		return ente.Album{}, false
	}
	return a.Album, true
}

// ensure returns the person's own collection of a type, creating it (as
// Ente's apps do: collection.ts createUncategorizedCollection,
// createFavoritesCollection) when missing.
func (l *Library) ensure(ctx context.Context, typ, name string) (ente.Album, error) {
	if a, ok := l.owned(typ); ok {
		return a, nil
	}
	c, err := l.createCollection(ctx, typ, name)
	if err != nil {
		return ente.Album{}, err
	}
	return ente.DecryptCollection(l.secrets, c)
}

// createCollection makes a collection: a new key sealed with the master
// key, the name sealed with the new key (collection.ts createCollection).
func (l *Library) createCollection(ctx context.Context, typ, name string) (ente.Collection, error) {
	key := entecrypto.NewStreamKey()
	encKey, keyNonce, err := entecrypto.SecretBoxSealBase64(key, l.secrets.MasterKey)
	if err != nil {
		return ente.Collection{}, err
	}
	encName, nameNonce, err := entecrypto.SecretBoxSealBase64([]byte(name), key)
	if err != nil {
		return ente.Collection{}, err
	}
	c, err := l.museum.CreateCollection(ctx, l.secrets, ente.NewCollection{
		EncryptedKey: encKey, KeyDecryptionNonce: keyNonce, EncryptedName: encName, NameDecryptionNonce: nameNonce, Type: typ,
	})
	if err != nil {
		return ente.Collection{}, err
	}
	if c.ID == 0 {
		return ente.Collection{}, errors.New("ente created no collection")
	}
	// museum answers with what it stored; make sure the key is ours.
	c.EncryptedKey, c.KeyDecryptionNonce, c.EncryptedName, c.NameDecryptionNonce = encKey, keyNonce, encName, nameNonce
	c.Owner.ID = l.secrets.UserID
	return c, nil
}

// sealFor seals each file key with a collection's key (CollectionFileItem).
func sealFor(a ente.Album, files []entry) ([]ente.CollectionFile, error) {
	out := make([]ente.CollectionFile, 0, len(files))
	for _, f := range files {
		enc, nonce, err := entecrypto.SecretBoxSealBase64(f.photo.Key, a.Key)
		if err != nil {
			return nil, err
		}
		out = append(out, ente.CollectionFile{ID: f.photo.ID, EncryptedKey: enc, KeyDecryptionNonce: nonce})
	}
	return out, nil
}

// batches calls fn on slices of at most ente.MaxBatch items.
func batches[T any](items []T, fn func([]T) error) error {
	for len(items) > 0 {
		n := min(len(items), ente.MaxBatch)
		if err := fn(items[:n]); err != nil {
			return err
		}
		items = items[n:]
	}
	return nil
}

func (l *Library) addFiles(ctx context.Context, a ente.Album, files []entry) error {
	return batches(files, func(b []entry) error {
		items, err := sealFor(a, b)
		if err != nil {
			return err
		}
		return l.museum.AddFiles(ctx, l.secrets, a.ID, items)
	})
}

func (l *Library) moveFiles(ctx context.Context, from int64, to ente.Album, files []entry) error {
	return batches(files, func(b []entry) error {
		items, err := sealFor(to, b)
		if err != nil {
			return err
		}
		return l.museum.MoveFiles(ctx, l.secrets, from, to.ID, items)
	})
}

func (l *Library) removeFiles(ctx context.Context, collectionID int64, files []entry) error {
	ids := make([]int64, 0, len(files))
	for _, f := range files {
		ids = append(ids, f.photo.ID)
	}
	return batches(ids, func(b []int64) error { return l.museum.RemoveFiles(ctx, l.secrets, collectionID, b) })
}

// removeOwn takes the person's own files out of their own collection: each
// moves to another of their collections already holding it, else to
// Uncategorized (collection.ts removeOwnFilesFromOwnCollection), so no file
// is left in no collection.
func (l *Library) removeOwn(ctx context.Context, collectionID int64, files []entry) error {
	groups := map[int64][]entry{}
	var rest []entry
	l.mu.RLock()
	for _, f := range files {
		target := int64(0)
		for id := range f.in {
			a := l.albums[id]
			if id != collectionID && a != nil && a.Owned(l.secrets.UserID) && a.Type != ente.TypeUncategorized {
				target = id
				break
			}
		}
		if target == 0 {
			rest = append(rest, f)
		} else {
			groups[target] = append(groups[target], f)
		}
	}
	l.mu.RUnlock()
	for target, group := range groups {
		to, ok := l.album(target)
		if !ok {
			rest = append(rest, group...)
			continue
		}
		if err := l.moveFiles(ctx, collectionID, to, group); err != nil {
			return err
		}
	}
	if len(rest) == 0 {
		return nil
	}
	uncategorized, err := l.ensure(ctx, ente.TypeUncategorized, uncategorizedName)
	if err != nil {
		return err
	}
	return l.moveFiles(ctx, collectionID, uncategorized, rest)
}

// SetFavorite adds the person's own photos to their Favorites (made if
// missing) or takes them out.
func (l *Library) SetFavorite(ctx context.Context, ids []int64, favorite bool) error {
	if err := l.lockWrite(); err != nil {
		return err
	}
	defer l.writeMu.Unlock()
	files, err := l.own(ids)
	if err != nil {
		return err
	}
	var fav ente.Album
	if favorite {
		if fav, err = l.ensure(ctx, ente.TypeFavorites, favoritesName); err != nil {
			return err
		}
	} else {
		var ok bool
		if fav, ok = l.owned(ente.TypeFavorites); !ok {
			return nil // no favorites at all: nothing to take out
		}
	}
	var todo []entry
	for _, f := range files {
		if f.in[fav.ID] != favorite {
			todo = append(todo, f)
		}
	}
	if len(todo) > 0 {
		if favorite {
			err = l.addFiles(ctx, fav, todo)
		} else {
			err = l.removeOwn(ctx, fav.ID, todo)
		}
		if err != nil {
			return err
		}
	}
	return l.refresh(ctx)
}

// Edit is a change to photos' details; nil fields stay as they are.
type Edit struct {
	// Archived moves photos to the archive or back to the timeline.
	Archived *bool
	// Taken is the new date; Local and Offset its wall-clock time and
	// offset when known ("2006-01-02T15:04:05", "+02:00").
	Taken         *time.Time
	Local, Offset string
	Lat, Lng      *float64
	Caption       *string
}

// Empty says the edit changes nothing.
func (e Edit) Empty() bool {
	return e.Archived == nil && e.Taken == nil && e.Lat == nil && e.Lng == nil && e.Caption == nil
}

// private and public are the magic metadata changes of an edit (Ente's
// keys: file.ts updateFilesVisibility, updateFileCaption,
// updateFilesLocation, the date editor's editedTime/dateTime/offsetTime).
func (e Edit) private() map[string]any {
	if e.Archived == nil {
		return nil
	}
	v := ente.VisibilityVisible
	if *e.Archived {
		v = ente.VisibilityArchived
	}
	return map[string]any{"visibility": v}
}

func (e Edit) public() map[string]any {
	m := map[string]any{}
	if e.Taken != nil {
		m["editedTime"] = e.Taken.UnixMicro()
		if e.Local != "" {
			m["dateTime"] = e.Local
		}
		if e.Offset != "" {
			m["offsetTime"] = e.Offset
		}
	}
	if e.Lat != nil && e.Lng != nil {
		m["lat"], m["long"] = *e.Lat, *e.Lng
	}
	if e.Caption != nil {
		m["caption"] = *e.Caption
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// EditPhotos changes the person's own photos' details (magic metadata).
// museum refuses an update when its copy moved on: then the list is
// refreshed and the update tried once more.
func (l *Library) EditPhotos(ctx context.Context, ids []int64, e Edit) error {
	if err := l.lockWrite(); err != nil {
		return err
	}
	defer l.writeMu.Unlock()
	if _, err := l.own(ids); err != nil {
		return err
	}
	for _, part := range []struct {
		public  bool
		changes map[string]any
	}{{false, e.private()}, {true, e.public()}} {
		if part.changes == nil {
			continue
		}
		err := l.updateMagic(ctx, ids, part.public, part.changes)
		if errors.Is(err, ente.ErrConflict) {
			if err = l.refresh(ctx); err == nil {
				err = l.updateMagic(ctx, ids, part.public, part.changes)
			}
		}
		if err != nil {
			return err
		}
	}
	return l.refresh(ctx)
}

func (l *Library) updateMagic(ctx context.Context, ids []int64, public bool, changes map[string]any) error {
	files, err := l.own(ids)
	if err != nil {
		return err
	}
	return batches(files, func(b []entry) error {
		updates := make([]ente.MagicUpdate, 0, len(b))
		for _, f := range b {
			current := f.photo.Private
			if public {
				current = f.photo.Public
			}
			m, err := sealMagic(current, changes, f.photo.Key)
			if err != nil {
				return err
			}
			updates = append(updates, ente.MagicUpdate{ID: f.photo.ID, MagicMetadata: m})
		}
		return l.museum.UpdateMagicMetadata(ctx, l.secrets, public, updates)
	})
}

// sealMagic merges changes into magic metadata and encrypts it with key,
// keeping museum's version (magic-metadata.ts createMagicMetadata: version
// 1 when there was none, count is the number of keys, null values dropped).
func sealMagic(current ente.Magic, changes map[string]any, key []byte) (ente.MagicMetadata, error) {
	data := map[string]any{}
	for k, v := range current.Data {
		if v != nil {
			data[k] = v
		}
	}
	for k, v := range changes {
		data[k] = v
	}
	b, err := json.Marshal(data)
	if err != nil {
		return ente.MagicMetadata{}, err
	}
	enc, header, err := entecrypto.EncryptChaCha20poly1305(b, key)
	if err != nil {
		return ente.MagicMetadata{}, err
	}
	version := current.Version
	if version == 0 {
		version = 1
	}
	return ente.MagicMetadata{
		Version: version, Count: len(data),
		Data: base64.StdEncoding.EncodeToString(enc), Header: base64.StdEncoding.EncodeToString(header),
	}, nil
}

// Trash moves the person's own photos to Ente's trash (collection.ts
// moveToTrash), never further: they can be restored in Ente until the trash
// is emptied there.
func (l *Library) Trash(ctx context.Context, ids []int64) error {
	if err := l.lockWrite(); err != nil {
		return err
	}
	defer l.writeMu.Unlock()
	files, err := l.own(ids)
	if err != nil {
		return err
	}
	items := make([]ente.TrashItem, 0, len(files))
	l.mu.RLock()
	for _, f := range files {
		// museum wants one of the person's own collections holding it.
		for id := range f.in {
			if a := l.albums[id]; a != nil && a.Owned(l.secrets.UserID) {
				items = append(items, ente.TrashItem{FileID: f.photo.ID, CollectionID: id})
				break
			}
		}
	}
	l.mu.RUnlock()
	if len(items) != len(files) {
		return errors.New("a photo is in none of its owner's collections")
	}
	if err := batches(items, func(b []ente.TrashItem) error { return l.museum.Trash(ctx, l.secrets, b) }); err != nil {
		return err
	}
	return l.refresh(ctx)
}
