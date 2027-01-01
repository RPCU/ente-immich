package ente_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/fakemuseum"
)

func TestLoginDecryptsTheAccount(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	a := m.AddAccount("ana@example.com", "correct horse")
	s, p, err := m.Client().Login(context.Background(), "ana@example.com", "correct horse")
	if err != nil || p != nil {
		t.Fatal(err)
	}
	if s.UserID != a.ID || !bytes.Equal(s.MasterKey, a.MasterKey) || !bytes.Equal(s.SecretKey, a.SecretKey) ||
		!bytes.Equal(s.PublicKey, a.PublicKey) || !bytes.Equal(s.Token, m.Token(a)) {
		t.Error("secrets differ from the account's")
	}
}

func TestLoginRefusals(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	m.AddAccount("ana@example.com", "pw")
	m.AddAccount("mfa@example.com", "pw").EmailMFA = true
	m.AddAccount("pk@example.com", "pw").Passkey = true
	c := m.Client()
	for _, tc := range []struct {
		email, password string
		want            error
	}{
		{"ana@example.com", "wrong", ente.ErrWrongPassword},
		{"nobody@example.com", "pw", ente.ErrNoAccount},
		{"mfa@example.com", "pw", ente.ErrEmailMFA},
		{"pk@example.com", "pw", ente.ErrPasskey},
	} {
		if _, _, err := c.Login(context.Background(), tc.email, tc.password); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.email, err, tc.want)
		}
	}
}

func TestLoginWithTOTP(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	a := m.AddAccount("ana@example.com", "pw")
	a.TOTP = "123456"
	c := m.Client()
	_, p, err := c.Login(context.Background(), "ana@example.com", "pw")
	if !errors.Is(err, ente.ErrNeedTOTP) || p == nil {
		t.Fatalf("got %v", err)
	}
	if _, err := c.CompleteTOTP(context.Background(), p, "000000"); !errors.Is(err, ente.ErrWrongTOTP) {
		t.Fatalf("wrong code: %v", err)
	}
	s, err := c.CompleteTOTP(context.Background(), p, "123456")
	if err != nil || !bytes.Equal(s.MasterKey, a.MasterKey) {
		t.Fatalf("right code: %v", err)
	}
	p.Wipe()
	if _, err := c.CompleteTOTP(context.Background(), p, "123456"); err == nil {
		t.Error("a wiped login still completed")
	}
}

func TestLogoutEndsTheToken(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	m.AddAccount("ana@example.com", "pw")
	c := m.Client()
	s, _, err := c.Login(context.Background(), "ana@example.com", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Logout(context.Background(), s); err != nil || m.LoggedOut() != 1 {
		t.Fatalf("logout: %v, %d", err, m.LoggedOut())
	}
	if _, err := c.Collections(context.Background(), s, 0); !errors.Is(err, ente.ErrUnauthorized) {
		t.Errorf("token still works: %v", err)
	}
	if err := c.Logout(context.Background(), s); err != nil {
		t.Errorf("second logout: %v", err)
	}
}

func TestStorageOutsideTheAllowedHostsIsRefused(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	a := m.AddAccount("ana@example.com", "pw")
	col := m.AddCollection(a, "Camera", fakemuseum.CollectionOptions{})
	id := m.AddFile(col, fakemuseum.FileSpec{Name: "a.jpg"})
	c := m.Client()
	s, _, _ := c.Login(context.Background(), "ana@example.com", "pw")
	if _, err := c.Thumbnail(context.Background(), s, id); err != nil {
		t.Fatalf("allowed host: %v", err)
	}
	for _, base := range []string{"https://evil.example", "http://" + m.StorageHost(), "https://user@" + m.StorageHost()} {
		m.StorageBase = base
		if _, err := c.Thumbnail(context.Background(), s, id); !errors.Is(err, ente.ErrStorageHost) {
			t.Errorf("%s: %v", base, err)
		}
		if _, err := c.FileURL(context.Background(), s, id); !errors.Is(err, ente.ErrStorageHost) {
			t.Errorf("%s: %v", base, err)
		}
	}
}

func TestLoginRefusesHugeKeyDerivation(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	c := m.Client()
	for i, limits := range [][2]int{{2 << 30, 1}, {1 << 30, 5}, {64 << 20, 17}, {512, 1}} {
		a := m.AddAccount(fmt.Sprintf("a%d@example.com", i), "pw")
		a.MemLimit, a.OpsLimit = limits[0], limits[1]
		start := time.Now()
		if _, _, err := c.Login(context.Background(), a.Email, "pw"); !errors.Is(err, ente.ErrUnsupportedKDF) {
			t.Errorf("%v: %v", limits, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Errorf("%v: derived anyway", limits)
		}
	}
}

func TestLoginRefusesAnInvalidSRPValue(t *testing.T) {
	m := fakemuseum.New()
	defer m.Close()
	m.AddAccount("ana@example.com", "pw").BadB = true
	_, _, err := m.Client().Login(context.Background(), "ana@example.com", "pw")
	if err == nil || !strings.Contains(err.Error(), "invalid SRP value") {
		t.Errorf("got %v", err)
	}
}
