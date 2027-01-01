package store

import (
	"context"
	"crypto/subtle"
	"sync"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
)

// Memory is a Store for tests.
type Memory struct {
	// Now dates new links (time.Now by default).
	Now   func() time.Time
	mu    sync.Mutex
	links map[string]*memLink
}

type memLink struct {
	Link
	keyHash []byte
}

// NewMemory makes an empty in-memory store.
func NewMemory() *Memory { return &Memory{Now: time.Now, links: map[string]*memLink{}} }

func (m *Memory) copyOf(l *memLink) *Link {
	c := l.Link
	c.HasKey = l.keyHash != nil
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
		if l.keyHash != nil && subtle.ConstantTimeCompare(l.keyHash, h) == 1 {
			return m.copyOf(l), nil
		}
	}
	return nil, nil
}

// Save implements Store.
func (m *Memory) Save(_ context.Context, subject, email string, s ente.Secrets, apiKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.links[subject] = &memLink{Link: Link{Subject: subject, Email: email, Secrets: s, Created: m.Now()}, keyHash: KeyHash(apiKey)}
	return nil
}

// Relink implements Store.
func (m *Memory) Relink(_ context.Context, subject, email string, s ente.Secrets) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.links[subject]; l != nil {
		l.Email, l.Secrets, l.Broken = email, s, false
	}
	return nil
}

// SetKey implements Store.
func (m *Memory) SetKey(_ context.Context, subject, apiKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.links[subject]; l != nil {
		l.keyHash = KeyHash(apiKey)
	}
	return nil
}

// MarkBroken implements Store.
func (m *Memory) MarkBroken(_ context.Context, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.links[subject]; l != nil {
		l.Broken = true
	}
	return nil
}

// Delete implements Store.
func (m *Memory) Delete(_ context.Context, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.links, subject)
	return nil
}
