// Package activity counts how each link's API key is used (reads, uploads,
// edits, moves to trash, the last use, where from and by which app), in
// memory, and writes it to the store at most once a minute and on shutdown:
// never a database write per request. It also switches off keys unused for
// 90 days.
package activity

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/store"
)

const (
	// FlushEvery is how often counts reach the database.
	FlushEvery = time.Minute
	// ExpireAfter is how long a key may go unused before it switches off.
	ExpireAfter = 90 * 24 * time.Hour
	// KeepTombstones is how long a switched-off key keeps its message.
	KeepTombstones = 180 * 24 * time.Hour
	// sweepEvery is how often expired keys are looked for.
	sweepEvery = 24 * time.Hour
	// maxApp bounds an app's name.
	maxApp = 60
)

// Kind is what a request did.
type Kind int

// Kinds of requests.
const (
	Read Kind = iota
	Upload
	Edit
	Trash
)

// Where a request came from (display only: see Via).
const (
	Inside   = "inside RPCU"
	Internet = "internet"
)

// Via says where a request came from: every request from the internet
// passes the gateway, which adds X-Forwarded-For; requests inside the
// cluster (Dawarich) have none. Display only: a client can send the header
// itself, but that only makes it look like "internet", never like "inside
// RPCU".
func Via(forwardedFor string) string {
	if strings.TrimSpace(forwardedFor) == "" {
		return Inside
	}
	return Internet
}

// AppName shortens a User-Agent to its product name ("Dawarich/0.25 (…)" →
// "Dawarich"): printable ASCII only, at most 60 characters. The page
// HTML-escapes it too.
func AppName(userAgent string) string {
	token, _, _ := strings.Cut(strings.TrimSpace(userAgent), " ")
	token, _, _ = strings.Cut(token, "/")
	var b strings.Builder
	for _, r := range token {
		if r > 0x20 && r < 0x7f && b.Len() < maxApp {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Tracker keeps the counts not yet written.
type Tracker struct {
	now func() time.Time

	mu      sync.Mutex
	pending map[store.Of]store.Activity
}

// New makes a tracker.
func New(now func() time.Time) *Tracker {
	if now == nil {
		now = time.Now
	}
	return &Tracker{now: now, pending: map[store.Of]store.Activity{}}
}

// Record counts one request of the key with this hash.
func (t *Tracker) Record(subject string, keyHash []byte, kind Kind, via, app string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	of := store.OfKey(subject, keyHash)
	a := t.pending[of]
	a.LastUsed, a.Via, a.App = t.now(), via, AppName(app)
	switch kind {
	case Read:
		a.Reads++
	case Upload:
		a.Uploads++
	case Edit:
		a.Edits++
	case Trash:
		a.Trashed++
	}
	t.pending[of] = a
}

// Pending is what is counted for a link but not written yet (the page adds
// it to what the store has).
func (t *Tracker) Pending(subject string, keyHash []byte) store.Activity {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pending[store.OfKey(subject, keyHash)]
}

// Forget drops a link's unwritten counts (it was replaced or deleted).
func (t *Tracker) Forget(subject string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for of := range t.pending {
		if of.Subject == subject {
			delete(t.pending, of)
		}
	}
}

// Flush writes the pending counts; on failure they are kept for the next
// try.
func (t *Tracker) Flush(ctx context.Context, s store.Store) error {
	t.mu.Lock()
	batch := t.pending
	t.pending = map[store.Of]store.Activity{}
	t.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	err := s.AddActivity(ctx, batch)
	if err != nil {
		t.mu.Lock()
		for of, a := range batch {
			t.pending[of] = a.Add(t.pending[of])
		}
		t.mu.Unlock()
	}
	return err
}

// Expire writes the pending counts, then switches off the keys unused for
// ExpireAfter; it returns their subjects.
func (t *Tracker) Expire(ctx context.Context, s store.Store) ([]string, error) {
	if err := t.Flush(ctx, s); err != nil {
		return nil, err
	}
	now := t.now()
	return s.Expire(ctx, now.Add(-ExpireAfter), now.Add(-KeepTombstones))
}

// Run flushes every minute and sweeps expired keys at start and daily
// (forget drops each expired person's library), until ctx ends; then it
// flushes one last time.
func (t *Tracker) Run(ctx context.Context, s store.Store, log *slog.Logger, forget func(subject string)) {
	flush := time.NewTicker(FlushEvery)
	defer flush.Stop()
	sweep := time.NewTicker(sweepEvery)
	defer sweep.Stop()
	expire := func() {
		c, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		gone, err := t.Expire(c, s)
		if err != nil {
			log.Warn("expiring keys", "error", ente.SafeError(err))
			return
		}
		for _, subject := range gone {
			forget(subject)
			log.Info("key switched off after 90 days unused", "sub", subject)
		}
	}
	expire()
	for {
		select {
		case <-flush.C:
			c, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := t.Flush(c, s); err != nil {
				log.Warn("writing activity", "error", ente.SafeError(err))
			}
			cancel()
		case <-sweep.C:
			expire()
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := t.Flush(c, s); err != nil {
				log.Warn("writing activity at shutdown", "error", ente.SafeError(err))
			}
			cancel()
			return
		}
	}
}

// Ago says how long ago t was, in plain words ("5 min ago").
func Ago(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(int(d/time.Minute), "min") + " ago"
	case d < 24*time.Hour:
		return plural(int(d/time.Hour), "hour") + " ago"
	default:
		return plural(int(d/(24*time.Hour)), "day") + " ago"
	}
}

func plural(n int, unit string) string {
	s := itoa(n) + " " + unit
	if n != 1 && unit != "min" {
		s += "s"
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
