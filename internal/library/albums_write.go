package library

import (
	"context"
	"errors"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/entecrypto"
)

// Why one photo of an album change did not go through (Immich's
// BulkIdErrorReason).
const (
	ReasonDuplicate    = "duplicate"
	ReasonNoPermission = "no_permission"
	ReasonNotFound     = "not_found"
)

// Result is one photo's outcome in an album change; Reason is "" when it
// went through.
type Result struct {
	ID     int64
	Reason string
}

// writableAlbum returns an album the person may see (ErrNotFound
// otherwise, favorites and the like included).
func (l *Library) writableAlbum(id int64) (ente.Album, error) {
	a, ok := l.album(id)
	if !ok || !a.IsAlbum() {
		return ente.Album{}, ErrNotFound
	}
	return a, nil
}

// CreateAlbum makes an album (collection.ts createAlbum), with its
// description (public magic metadata caption) and photos.
func (l *Library) CreateAlbum(ctx context.Context, name, description string, ids []int64) (int64, []Result, error) {
	if err := l.lockWrite(); err != nil {
		return 0, nil, err
	}
	c, err := l.createCollection(ctx, "album", name)
	if err == nil && description != "" {
		var a ente.Album
		if a, err = ente.DecryptCollection(l.secrets, c); err == nil {
			err = l.setDescription(ctx, a, description)
		}
	}
	if err == nil {
		err = l.refresh(ctx)
	}
	l.writeMu.Unlock()
	if err != nil {
		return 0, nil, err
	}
	if len(ids) == 0 {
		return c.ID, nil, nil
	}
	results, err := l.AddToAlbum(ctx, c.ID, ids)
	return c.ID, results, err
}

func (l *Library) setDescription(ctx context.Context, a ente.Album, description string) error {
	m, err := sealMagic(a.Public, map[string]any{"caption": description}, a.Key)
	if err != nil {
		return err
	}
	return l.museum.UpdateCollectionPublicMagicMetadata(ctx, l.secrets, a.ID, m)
}

// UpdateAlbum renames an album of the person's and/or sets its description
// (nil: unchanged). Only its owner may (museum's rule).
func (l *Library) UpdateAlbum(ctx context.Context, id int64, name, description *string) error {
	if err := l.lockWrite(); err != nil {
		return err
	}
	defer l.writeMu.Unlock()
	a, err := l.writableAlbum(id)
	if err != nil {
		return err
	}
	if !a.Owned(l.secrets.UserID) {
		return ErrForbidden
	}
	if name != nil && *name != a.Name {
		enc, nonce, err := entecrypto.SecretBoxSealBase64([]byte(*name), a.Key)
		if err != nil {
			return err
		}
		if err := l.museum.RenameCollection(ctx, l.secrets, a.ID, enc, nonce); err != nil {
			return err
		}
	}
	if description != nil && *description != a.Description {
		err := l.setDescription(ctx, a, *description)
		if errors.Is(err, ente.ErrConflict) {
			if err = l.refresh(ctx); err == nil {
				if a, err = l.writableAlbum(id); err == nil {
					err = l.setDescription(ctx, a, *description)
				}
			}
		}
		if err != nil {
			return err
		}
	}
	return l.refresh(ctx)
}

// DeleteAlbum deletes an album of the person's and keeps its photos: their
// own move to another collection of theirs (Uncategorized at worst),
// others' (added by collaborators) just leave it, then the empty album is
// deleted (collection.ts deleteCollection with keepFiles).
func (l *Library) DeleteAlbum(ctx context.Context, id int64) error {
	if err := l.lockWrite(); err != nil {
		return err
	}
	defer l.writeMu.Unlock()
	a, err := l.writableAlbum(id)
	if err != nil {
		return err
	}
	if !a.Owned(l.secrets.UserID) {
		return ErrForbidden
	}
	var own, others []entry
	l.mu.RLock()
	for _, e := range l.files {
		if !e.in[id] {
			continue
		}
		if e.photo.OwnerID == l.secrets.UserID {
			own = append(own, l.copyEntry(e))
		} else {
			others = append(others, l.copyEntry(e))
		}
	}
	l.mu.RUnlock()
	if err := l.removeOwn(ctx, id, own); err != nil {
		return err
	}
	if err := l.removeFiles(ctx, id, others); err != nil {
		return err
	}
	if err := l.museum.DeleteEmptyCollection(ctx, l.secrets, id); err != nil {
		return err
	}
	return l.refresh(ctx)
}

// AddToAlbum adds the person's own photos to an album they own or
// collaborate on. Someone else's photo is refused (Ente would copy it).
func (l *Library) AddToAlbum(ctx context.Context, id int64, ids []int64) ([]Result, error) {
	if err := l.lockWrite(); err != nil {
		return nil, err
	}
	defer l.writeMu.Unlock()
	a, err := l.writableAlbum(id)
	if err != nil {
		return nil, err
	}
	if !a.CanAdd(l.secrets.UserID) {
		return nil, ErrForbidden
	}
	results, todo := l.sortOut(ids, func(e *entry) string {
		switch {
		case e.in[id]:
			return ReasonDuplicate
		case e.photo.OwnerID != l.secrets.UserID:
			return ReasonNoPermission
		}
		return ""
	})
	if len(todo) > 0 {
		if err := l.addFiles(ctx, a, todo); err != nil {
			return nil, err
		}
		if err := l.refresh(ctx); err != nil {
			return nil, err
		}
	}
	return results, nil
}

// RemoveFromAlbum takes photos out of an album without deleting them. In
// their own album a person's photos move to another of their collections;
// in someone else's album a person may take out their own photos, and an
// admin anyone's (collection.ts removeFromCollection).
func (l *Library) RemoveFromAlbum(ctx context.Context, id int64, ids []int64) ([]Result, error) {
	if err := l.lockWrite(); err != nil {
		return nil, err
	}
	defer l.writeMu.Unlock()
	a, err := l.writableAlbum(id)
	if err != nil {
		return nil, err
	}
	me := l.secrets.UserID
	mine, admin := a.Owned(me), a.Role(me) == "ADMIN"
	results, todo := l.sortOut(ids, func(e *entry) string {
		switch {
		case !e.in[id]:
			return ReasonNotFound
		case !mine && !admin && e.photo.OwnerID != me:
			return ReasonNoPermission
		}
		return ""
	})
	var own, others []entry
	for _, e := range todo {
		if mine && e.photo.OwnerID == me {
			own = append(own, e)
		} else {
			others = append(others, e)
		}
	}
	if err := l.removeOwn(ctx, id, own); err != nil {
		return nil, err
	}
	if err := l.removeFiles(ctx, id, others); err != nil {
		return nil, err
	}
	if len(todo) > 0 {
		if err := l.refresh(ctx); err != nil {
			return nil, err
		}
	}
	return results, nil
}

// sortOut splits ids into a result each (not found when the person can't
// see it, else what reason says) and the entries to act on.
func (l *Library) sortOut(ids []int64, reason func(*entry) string) ([]Result, []entry) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	results := make([]Result, 0, len(ids))
	var todo []entry
	seen := map[int64]bool{}
	for _, id := range ids {
		e := l.files[id]
		r := Result{ID: id}
		if e == nil {
			r.Reason = ReasonNotFound
		} else if _, ok := l.visible(e); !ok {
			r.Reason = ReasonNotFound
		} else if seen[id] {
			r.Reason = ReasonDuplicate
		} else {
			r.Reason = reason(e)
		}
		if r.Reason == "" {
			seen[id] = true
			todo = append(todo, l.copyEntry(e))
		}
		results = append(results, r)
	}
	return results, todo
}
