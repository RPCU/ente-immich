package activity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/store"
)

func TestAppNameAndVia(t *testing.T) {
	for ua, want := range map[string]string{
		"Dawarich/0.25.3 (+https://dawarich.app)": "Dawarich",
		"TREK":                          "TREK",
		"":                              "",
		"<script>alert(1)</script>/1":   "<script>alert(1)<",
		"Ünïcode\x00\x07App/2":          "ncodeApp",
		string(make([]byte, 200)) + "x": "x",
		"averyveryveryveryveryveryveryveryveryveryveryveryverylongappname1234567890/1": "averyveryveryveryveryveryveryveryveryveryveryveryverylongapp",
	} {
		if got := AppName(ua); got != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
	}
	if Via("") != Inside || Via("  ") != Inside || Via("1.2.3.4") != Internet {
		t.Error("via")
	}
}

type failing struct{ store.Store }

func (failing) AddActivity(context.Context, map[store.Of]store.Activity) error {
	return errors.New("db down")
}

func TestRecordAndFlush(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tr := New(func() time.Time { return now })
	s := store.NewMemory()
	s.Now = func() time.Time { return now }
	key := store.NewKey()
	hash := store.KeyHash(key)
	_ = s.Save(ctx, "sub-ana", "ana@example.com", ente.Secrets{}, key, nil)
	for _, k := range []Kind{Read, Read, Upload, Edit, Trash} {
		tr.Record("sub-ana", hash, k, Internet, "TREK/2")
	}
	now = now.Add(time.Minute)
	tr.Record("sub-ana", hash, Read, Inside, "Dawarich/1")
	if p := tr.Pending("sub-ana", hash); p.Reads != 3 || p.App != "Dawarich" || p.Via != Inside {
		t.Errorf("pending: %+v", p)
	}
	// Nothing reaches the store before a flush.
	if l, _ := s.Get(ctx, "sub-ana"); l.Activity.Reads != 0 {
		t.Error("written per request")
	}
	// A failed flush keeps the counts.
	if err := tr.Flush(ctx, failing{s}); err == nil || tr.Pending("sub-ana", hash).Reads != 3 {
		t.Error("counts lost on a failed flush")
	}
	if err := tr.Flush(ctx, s); err != nil {
		t.Fatal(err)
	}
	l, _ := s.Get(ctx, "sub-ana")
	if a := l.Activity; a.Reads != 3 || a.Uploads != 1 || a.Edits != 1 || a.Trashed != 1 || a.App != "Dawarich" || !a.LastUsed.Equal(now) {
		t.Errorf("stored: %+v", a)
	}
	if tr.Pending("sub-ana", hash).Reads != 0 {
		t.Error("pending not cleared")
	}
}

func TestExpire(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	tr := New(clock)
	s := store.NewMemory()
	s.Now = clock
	old, used := store.NewKey(), store.NewKey()
	_ = s.Save(ctx, "sub-old", "o@example.com", ente.Secrets{}, old, nil)
	_ = s.Save(ctx, "sub-used", "u@example.com", ente.Secrets{}, used, nil)
	usedHash := store.KeyHash(used)
	now = now.Add(80 * 24 * time.Hour)
	tr.Record("sub-used", usedHash, Read, Inside, "Dawarich")
	now = now.Add(11 * 24 * time.Hour) // 91 days after both were made
	gone, err := tr.Expire(ctx, s)
	if err != nil || len(gone) != 1 || gone[0] != "sub-old" {
		t.Fatalf("%v %v", gone, err)
	}
	if at, _ := s.ExpiredKey(ctx, old); at == nil || !at.Equal(now) {
		t.Errorf("tombstone: %v", at)
	}
	if l, _ := s.ByKey(ctx, used); l == nil {
		t.Error("a used key was switched off (pending use not flushed first?)")
	}
	now = now.Add(181 * 24 * time.Hour)
	_, _ = tr.Expire(ctx, s)
	if at, _ := s.ExpiredKey(ctx, old); at != nil {
		t.Error("tombstone kept past 180 days")
	}
}

func TestAgo(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]string{
		10 * time.Second: "just now", 5 * time.Minute: "5 min ago", time.Hour: "1 hour ago",
		3 * time.Hour: "3 hours ago", 24 * time.Hour: "1 day ago", 50 * 24 * time.Hour: "50 days ago",
	} {
		if got := Ago(now.Add(-d), now); got != want {
			t.Errorf("%v: %q", d, got)
		}
	}
}

// A late request of a replaced key counts for that key, not the new one.
func TestActivityPerKey(t *testing.T) {
	ctx := context.Background()
	tr := New(nil)
	s := store.NewMemory()
	oldKey, newKey := store.NewKey(), store.NewKey()
	_ = s.Save(ctx, "sub-ana", "ana@example.com", ente.Secrets{}, newKey, nil)
	tr.Record("sub-ana", store.KeyHash(oldKey), Upload, Internet, "Old")
	tr.Record("sub-ana", store.KeyHash(newKey), Read, Inside, "New")
	if tr.Pending("sub-ana", store.KeyHash(newKey)).Uploads != 0 {
		t.Error("old key counted for the new one")
	}
	_ = tr.Flush(ctx, s)
	if l, _ := s.Get(ctx, "sub-ana"); l.Activity.Uploads != 0 || l.Activity.Reads != 1 || l.Activity.App != "New" {
		t.Errorf("%+v", l.Activity)
	}
}
