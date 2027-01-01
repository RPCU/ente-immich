package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

const sealKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // 32 bytes

func TestLoad(t *testing.T) {
	c, err := Load(env(map[string]string{
		"ENTE_IMMICH_PUBLIC_URL":         "https://photos-code.rpcu.io/",
		"ENTE_IMMICH_OIDC_CLIENT_ID":     "id",
		"ENTE_IMMICH_OIDC_CLIENT_SECRET": "secret",
		"ENTE_IMMICH_DATABASE_URL":       "postgresql://u:p@db:5432/d?sslmode=verify-full&sslrootcert=/etc/ca.crt",
		"ENTE_IMMICH_SEAL_KEY":           sealKey,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != DefaultIssuer || c.PublicURL != "https://photos-code.rpcu.io" || c.BasePath != "/apps" || c.Port != "8080" || c.APIPort != "8081" ||
		c.EnteAPI != DefaultEnteAPI || c.ImmichURL != DefaultImmichURL || len(c.SealKey) != 32 ||
		len(c.StorageHosts) != 1 || c.StorageHosts[0] != "photos-s3.rpcu.io" || c.APIPublicURL != DefaultAPIPublicURL ||
		len(c.TrustedProxies) != 0 || !strings.Contains(c.DatabaseURL, "sslrootcert=/etc/ca.crt") {
		t.Errorf("%+v", c)
	}
}

func TestLoadReportsEverythingWithoutValues(t *testing.T) {
	_, err := Load(env(map[string]string{
		"ENTE_IMMICH_PUBLIC_URL":   "http://insecure.example",
		"ENTE_IMMICH_SEAL_KEY":     "c2hvcnQ=",
		"ENTE_IMMICH_DATABASE_URL": "postgres://user:hunter2@db",
		"ENTE_IMMICH_ENTE_API":     "ftp://museum",
		"ENTE_IMMICH_API_PORT":     "8080",
	}))
	if err == nil {
		t.Fatal("accepted")
	}
	msg := err.Error()
	for _, want := range []string{"OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "PUBLIC_URL must be", "SEAL_KEY must be 32 bytes", "ENTE_API must be", "must differ"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %q", want, msg)
		}
	}
	for _, secret := range []string{"hunter2", "c2hvcnQ="} {
		if strings.Contains(msg, secret) {
			t.Errorf("the error quotes a value: %q", msg)
		}
	}
}

func TestLoadRejectsBadPorts(t *testing.T) {
	_, err := Load(env(map[string]string{"ENTE_IMMICH_LISTEN_PORT": "http", "ENTE_IMMICH_API_PORT": "70000"}))
	if err == nil || !strings.Contains(err.Error(), "LISTEN_PORT must be a port") || !strings.Contains(err.Error(), "API_PORT must be a port") {
		t.Errorf("got %v", err)
	}
}

func TestLoadRefusesMissingOrShortSealKey(t *testing.T) {
	base := map[string]string{
		"ENTE_IMMICH_PUBLIC_URL": "https://x.example", "ENTE_IMMICH_OIDC_CLIENT_ID": "id",
		"ENTE_IMMICH_OIDC_CLIENT_SECRET": "s", "ENTE_IMMICH_DATABASE_URL": "postgres://x",
	}
	for key, want := range map[string]string{"": "SEAL_KEY is required", "c2hvcnQ=": "SEAL_KEY must be 32 bytes", "%%%": "not standard base64"} {
		m := map[string]string{"ENTE_IMMICH_SEAL_KEY": key}
		for k, v := range base {
			m[k] = v
		}
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("seal key %q: got %v", key, err)
		}
	}
}

func TestLoadStorageHosts(t *testing.T) {
	m := map[string]string{
		"ENTE_IMMICH_PUBLIC_URL": "https://x.example", "ENTE_IMMICH_OIDC_CLIENT_ID": "id", "ENTE_IMMICH_SEAL_KEY": sealKey,
		"ENTE_IMMICH_OIDC_CLIENT_SECRET": "s", "ENTE_IMMICH_DATABASE_URL": "postgres://x",
		"ENTE_IMMICH_STORAGE_HOSTS": " S3.Example , s3.example:8443 ",
	}
	c, err := Load(env(m))
	if err != nil || len(c.StorageHosts) != 2 || c.StorageHosts[0] != "s3.example" || c.StorageHosts[1] != "s3.example:8443" {
		t.Fatalf("%v %v", c.StorageHosts, err)
	}
	for _, bad := range []string{"https://s3.example", "s3.example/path", "user@s3.example", ","} {
		m["ENTE_IMMICH_STORAGE_HOSTS"] = bad
		if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "STORAGE_HOSTS") {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

func TestLoadTrustedProxies(t *testing.T) {
	m := map[string]string{
		"ENTE_IMMICH_PUBLIC_URL": "https://x.example", "ENTE_IMMICH_OIDC_CLIENT_ID": "id", "ENTE_IMMICH_SEAL_KEY": sealKey,
		"ENTE_IMMICH_OIDC_CLIENT_SECRET": "s", "ENTE_IMMICH_DATABASE_URL": "postgres://x",
		"ENTE_IMMICH_TRUSTED_PROXIES": "10.0.0.0/8, 192.168.1.7/32", "ENTE_IMMICH_API_PUBLIC_URL": "https://api.example/",
	}
	c, err := Load(env(m))
	if err != nil || len(c.TrustedProxies) != 2 || c.TrustedProxies[0].String() != "10.0.0.0/8" || c.APIPublicURL != "https://api.example" {
		t.Fatalf("%v %v %v", c.TrustedProxies, c.APIPublicURL, err)
	}
	m["ENTE_IMMICH_TRUSTED_PROXIES"] = "10.0.0.1"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
		t.Errorf("bare address accepted: %v", err)
	}
	m["ENTE_IMMICH_TRUSTED_PROXIES"], m["ENTE_IMMICH_API_PUBLIC_URL"] = "", "http://api.example"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "API_PUBLIC_URL") {
		t.Errorf("http API address accepted: %v", err)
	}
}

func TestLoadBasePath(t *testing.T) {
	base := map[string]string{
		"ENTE_IMMICH_PUBLIC_URL": "https://code.example", "ENTE_IMMICH_OIDC_CLIENT_ID": "id", "ENTE_IMMICH_OIDC_CLIENT_SECRET": "s",
		"ENTE_IMMICH_DATABASE_URL": "postgres://db", "ENTE_IMMICH_SEAL_KEY": sealKey,
	}
	for path, ok := range map[string]bool{"/apps": true, "/apps/": true, "/my-apps/v2": true, "apps": false, "/Apps": false, "/a//b": false, "/a b": false, "/a?x": false} {
		base["ENTE_IMMICH_BASE_PATH"] = path
		c, err := Load(env(base))
		if (err == nil) != ok {
			t.Errorf("%q: %v", path, err)
		}
		if ok && c.BasePath != strings.TrimRight(path, "/") {
			t.Errorf("%q: got %q", path, c.BasePath)
		}
	}
	delete(base, "ENTE_IMMICH_BASE_PATH")
	base["ENTE_IMMICH_PUBLIC_URL"] = "https://code.example/apps"
	if _, err := Load(env(base)); err == nil || !strings.Contains(err.Error(), "host only") {
		t.Errorf("a path in PUBLIC_URL was accepted: %v", err)
	}
}
