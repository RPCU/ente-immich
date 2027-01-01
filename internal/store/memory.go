package store

import (
	"bytes"
	"context"
	"sync"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
)

// Memory is a Store for tests. It locks secrets exactly like Postgres
// (with a random seal key).
type Memory struct {
	// Now dates links and tombstones (time.Now by default).
	Now func() time.Time
	// BeforeNarrow, if set, runs at the start of Narrow (tests: a New key
	// racing a narrowing).
	BeforeNarrow func()
	mu           sync.Mutex
	sealer       *Sealer
	links        map[string]*memLink
	tombstones   map[string]tombstone // by key hash
}

type memLink struct {
	Link
	keyHash, mac []byte
}

type tombstone struct {
	subject string
	at      time.Time
}

// NewMemory makes an empty in-memory store.
func NewMemory() *Memory {
	z, _ := NewSealer(randomKey())
	return &Memory{Now: time.Now, sealer: z, links: map[string]*memLink{}, tombstones: map[string]tombstone{}}
}

func randomKey() []byte {
	b, _ := keyBytes(NewKey())
	return b
}

func (m *Memory) copyOf(l *memLink) *Link {
	c := l.Link
	c.Granted, c.Perms = ParsePerms(l.Granted.String()), ParsePerms(l.Perms.String())
	c.HasKey, c.KeyHash = l.keyHash != nil, l.keyHash
	m.sealer.checkPerms(&c, l.mac)
	return &c
}

// Get implements Store.
func (m *Memory) Get(_ context.Context, subject string) (*Link, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.links[subject]; l != nil {
		return m.copyOf(l), nil
	}
	return nil, nil
}

// ByKey implements Store.
func (m *Memory) ByKey(_ context.Context, apiKey string) (*Link, error) {
	if !ValidKey(apiKey) {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h := KeyHash(apiKey)
	for _, l := range m.links {
		if bytes.Equal(l.keyHash, h) {
			return m.copyOf(l), nil
		}
	}
	return nil, nil
}

// Unlock implements Store.
func (m *Memory) Unlock(l *Link, apiKey string) (ente.Secrets, error) {
	return m.sealer.unlock(l.Subject, apiKey, l.Granted, l.sealed, l.salt)
}

// Save implements Store.
func (m *Memory) Save(_ context.Context, subject, email string, s ente.Secrets, apiKey string, granted Perms) error {
	sealed, salt, err := m.sealer.lock(subject, apiKey, granted, s)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forgetTombstones(subject)
	m.links[subject] = &memLink{Link: Link{
		Subject: subject, Email: email, Created: m.Now(), sealed: sealed, salt: salt,
		Granted: ParsePerms(granted.String()), Perms: ParsePerms(granted.String()),
	}, keyHash: KeyHash(apiKey), mac: m.sealer.permsMAC(subject, KeyHash(apiKey), granted)}
	return nil
}

// Narrow implements Store.
func (m *Memory) Narrow(_ context.Context, subject string, keyHash []byte, perms Perms) error {
	if m.BeforeNarrow != nil {
		m.BeforeNarrow()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.links[subject]
	if l == nil || !bytes.Equal(l.keyHash, keyHash) {
		return ErrKeyChanged
	}
	cur := m.copyOf(l) // MAC checked
	l.Perms = perms.And(cur.Perms)
	l.mac = m.sealer.permsMAC(subject, keyHash, l.Perms)
	return nil
}

// Tamper sets a link's stored permission columns as a database writer
// could; withSealKey also writes a valid MAC, as one holding the seal key
// could (tests).
func (m *Memory) Tamper(subject string, granted, perms Perms, withSealKey bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.links[subject]; l != nil {
		l.Granted, l.Perms = granted, perms
		if withSealKey {
			l.mac = m.sealer.permsMAC(subject, l.keyHash, perms)
		}
	}
}

// MarkBroken implements Store.
func (m *Memory) MarkBroken(_ context.Context, subject string, keyHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.links[subject]; l != nil && bytes.Equal(l.keyHash, keyHash) {
		l.Broken = true
	}
	return nil
}

// Delete implements Store.
func (m *Memory) Delete(_ context.Context, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.links, subject)
	m.forgetTombstones(subject)
	return nil
}

func (m *Memory) forgetTombstones(subject string) {
	for h, t := range m.tombstones {
		if t.subject == subject {
			delete(m.tombstones, h)
		}
	}
}

// AddActivity implements Store.
func (m *Memory) AddActivity(_ context.Context, by map[Of]Activity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for of, a := range by {
		if l := m.links[of.Subject]; l != nil && string(l.keyHash) == of.KeyHash {
			l.Activity = l.Activity.Add(a)
		}
	}
	return nil
}

// Expire implements Store.
func (m *Memory) Expire(_ context.Context, unusedSince, forgetBefore time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for subject, l := range m.links {
		last := l.Activity.LastUsed
		if last.IsZero() {
			last = l.Created
		}
		if last.Before(unusedSince) {
			out = append(out, subject)
			if l.keyHash != nil {
				m.tombstones[string(l.keyHash)] = tombstone{subject: subject, at: m.Now()}
			}
			delete(m.links, subject)
		}
	}
	for h, t := range m.tombstones {
		if t.at.Before(forgetBefore) {
			delete(m.tombstones, h)
		}
	}
	return out, nil
}

// ExpiredKey implements Store.
func (m *Memory) ExpiredKey(_ context.Context, apiKey string) (*time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.tombstones[string(KeyHash(apiKey))]; ok {
		return &t.at, nil
	}
	return nil, nil
}

// ExpiredFor implements Store.
func (m *Memory) ExpiredFor(_ context.Context, subject string) (*time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.links[subject] != nil {
		return nil, nil
	}
	var last *time.Time
	for _, t := range m.tombstones {
		if t.subject == subject && (last == nil || t.at.After(*last)) {
			at := t.at
			last = &at
		}
	}
	return last, nil
}
