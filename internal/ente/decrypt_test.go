package ente_test

import (
	"context"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/fakemuseum"
)

func ptr(f float64) *float64 { return &f }

// photos logs in and decrypts every file of every collection.
func photos(t *testing.T, m *fakemuseum.Museum, email string) (map[string]ente.Photo, map[string]ente.Album) {
	t.Helper()
	c := m.Client()
	s, _, err := c.Login(context.Background(), email, "pw")
	if err != nil {
		t.Fatal(err)
	}
	cols, err := c.Collections(context.Background(), s, 0)
	if err != nil {
		t.Fatal(err)
	}
	out, albums := map[string]ente.Photo{}, map[string]ente.Album{}
	for _, col := range cols {
		a, err := ente.DecryptCollection(s, col)
		if err != nil {
			t.Fatal(err)
		}
		albums[a.Name] = a
		var since int64
		for {
			files, more, err := c.Diff(context.Background(), s, col.ID, since)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				since = max(since, f.UpdationTime)
				p, err := ente.DecryptFile(a, f)
				if err != nil {
					t.Fatal(err)
				}
				out[p.Name] = p
			}
			if !more {
				break
			}
		}
	}
	return out, albums
}

func TestDecryptPrecedence(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	a := m.AddAccount("ana@example.com", "pw")
	col := m.AddCollection(a, "Camera", fakemuseum.CollectionOptions{})
	taken := time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC)
	edited := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	m.AddFile(col, fakemuseum.FileSpec{Name: "plain.jpg", Taken: taken, Lat: ptr(48.85), Lng: ptr(2.35)})
	m.AddFile(col, fakemuseum.FileSpec{Name: "zero.jpg", Taken: taken, Lat: ptr(0), Lng: ptr(0)})
	m.AddFile(col, fakemuseum.FileSpec{
		Name:  "edited.jpg",
		Taken: taken,
		Lat:   ptr(48.85),
		Lng:   ptr(2.35),
		Pub: map[string]any{
			"editedTime": edited.UnixMicro(),
			"lat":        35.68,
			"long":       139.69,
			"editedName": "renamed.jpg",
			"dateTime":   "2020-01-02T12:04:05",
			"w":          4000,
			"h":          3000,
		},
	})
	m.AddFile(col, fakemuseum.FileSpec{Name: "removed.jpg", Taken: taken, Lat: ptr(48.85), Lng: ptr(2.35), Pub: map[string]any{"lat": 0.0, "long": 0.0}})
	m.AddFile(col, fakemuseum.FileSpec{Name: "archived.mov", Taken: taken, Video: true, Private: map[string]any{"visibility": 1}})
	m.AddFile(col, fakemuseum.FileSpec{Name: "hidden.jpg", Taken: taken, Private: map[string]any{"visibility": 2}})
	got, _ := photos(t, m, "ana@example.com")

	if p := got["plain.jpg"]; !p.Taken.Equal(taken) || p.Lat == nil || *p.Lat != 48.85 || *p.Lng != 2.35 {
		t.Errorf("plain: %+v", p)
	}
	if p := got["zero.jpg"]; p.Lat != nil {
		t.Errorf("0,0 is no location: %v", *p.Lat)
	}
	p := got["renamed.jpg"]
	if !p.Taken.Equal(edited) || p.Lat == nil || *p.Lat != 35.68 || p.Local != "2020-01-02T12:04:05" || p.Width != 4000 || p.Height != 3000 {
		t.Errorf("edited: %+v", p)
	}
	if p := got["removed.jpg"]; p.Lat != nil {
		t.Error("an edited 0,0 removes the location, with no fallback")
	}
	if p := got["archived.mov"]; !p.Archived || !p.Video() || p.Duration != 12 {
		t.Errorf("archived video: %+v", p)
	}
	if p := got["hidden.jpg"]; !p.Hidden {
		t.Error("hidden not read")
	}
}

func TestDecryptSharedCollection(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	ana := m.AddAccount("ana@example.com", "pw")
	bo := m.AddAccount("bo@example.com", "pw")
	col := m.AddCollection(bo, "Trip", fakemuseum.CollectionOptions{})
	m.AddFile(col, fakemuseum.FileSpec{Name: "bo.jpg"})
	m.Share(col, ana)
	got, albums := photos(t, m, "ana@example.com")
	if a := albums["Trip"]; a.OwnerID != bo.ID || a.Owned(ana.ID) || !a.IsAlbum() {
		t.Errorf("album: %+v", a)
	}
	if p, ok := got["bo.jpg"]; !ok || p.OwnerID != bo.ID {
		t.Errorf("shared photo: %+v", p)
	}
}
