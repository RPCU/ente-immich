// Package config reads the ENTE_IMMICH_* environment variables.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// DefaultIssuer is RPCU's Zitadel.
const DefaultIssuer = "https://rpcu-gabeck.eu1.zitadel.cloud"

// DefaultEnteAPI is museum inside the cluster.
const DefaultEnteAPI = "http://ente-museum.ente.svc:8080"

// DefaultImmichURL is what people type in Dawarich as the Immich address.
const DefaultImmichURL = "http://ente-immich.ente.svc:8081"

// DefaultAPIPublicURL is the API's address for apps outside RPCU: the
// gateway strips /immich before the request reaches the API port.
const DefaultAPIPublicURL = "https://photos-api.rpcu.io/immich"

// DefaultBasePath is where the setup page lives on PUBLIC_URL's host, which
// it shares with the sign-in code page (ente-code keeps /).
const DefaultBasePath = "/apps"

// DefaultStorageHosts is where museum's signed file addresses may point.
const DefaultStorageHosts = "photos-s3.rpcu.io"

// Config is the validated configuration.
type Config struct {
	// Port is LISTEN_PORT, the setup page: Kubernetes sets ENTE_IMMICH_PORT=
	// tcp://… itself for a Service named ente-immich.
	Port string
	// APIPort is API_PORT, the Immich-compatible API (cluster only).
	APIPort string
	// PublicURL is the setup page's host, e.g. https://photos-code.rpcu.io.
	PublicURL string
	// BasePath is the page's path on that host (e.g. /apps): every page,
	// file, form and the sign-in callback live under it.
	BasePath     string
	Issuer       string
	ClientID     string
	ClientSecret string
	// DatabaseURL is the bridge's own database (links and API key hashes).
	DatabaseURL string
	// SealKey encrypts the Ente secrets stored in the database.
	SealKey []byte
	// EnteAPI is museum, e.g. http://ente-museum.ente.svc:8080.
	EnteAPI string
	// ImmichURL is shown to people as the address to type in Dawarich.
	ImmichURL string
	// StorageHosts are the only hosts (host or host:port) the bridge
	// downloads thumbnails and originals from, over https: museum's signed
	// addresses pointing anywhere else are refused.
	StorageHosts []string
	// APIPublicURL is the API's public address, shown to people for apps
	// outside RPCU (TREK…).
	APIPublicURL string
	// TrustedProxies are the peers whose X-Forwarded-For is believed (the
	// gateway). Empty: X-Forwarded-For is ignored.
	TrustedProxies []netip.Prefix
	// UploadDir holds uploads while they are encrypted, up to 4 GiB each
	// and 4 at once ("": the system's temporary directory).
	UploadDir string
}

// Load reads the configuration and reports every problem at once. Values are
// never part of an error: some are secrets.
func Load(getenv func(string) string) (Config, error) {
	get := func(name, fallback string) string {
		if v := strings.TrimSpace(getenv("ENTE_IMMICH_" + name)); v != "" {
			return v
		}
		return fallback
	}
	c := Config{
		Port:         get("LISTEN_PORT", "8080"),
		APIPort:      get("API_PORT", "8081"),
		PublicURL:    strings.TrimRight(get("PUBLIC_URL", ""), "/"),
		BasePath:     strings.TrimRight(get("BASE_PATH", DefaultBasePath), "/"),
		Issuer:       strings.TrimRight(get("OIDC_ISSUER", DefaultIssuer), "/"),
		ClientID:     get("OIDC_CLIENT_ID", ""),
		ClientSecret: get("OIDC_CLIENT_SECRET", ""),
		DatabaseURL:  get("DATABASE_URL", ""),
		EnteAPI:      strings.TrimRight(get("ENTE_API", DefaultEnteAPI), "/"),
		ImmichURL:    strings.TrimRight(get("IMMICH_URL", DefaultImmichURL), "/"),
		APIPublicURL: strings.TrimRight(get("API_PUBLIC_URL", DefaultAPIPublicURL), "/"),
		UploadDir:    get("UPLOAD_DIR", ""),
	}
	var errs []error
	for _, h := range strings.Split(get("STORAGE_HOSTS", DefaultStorageHosts), ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if u, err := url.Parse("https://" + h); err != nil || u.Host != h || u.Path != "" || strings.ContainsAny(h, "/@?#") {
			errs = append(errs, errors.New("ENTE_IMMICH_STORAGE_HOSTS must be a comma-separated list of host names (host or host:port)"))
			break
		}
		c.StorageHosts = append(c.StorageHosts, h)
	}
	if len(c.StorageHosts) == 0 && len(errs) == 0 {
		errs = append(errs, errors.New("ENTE_IMMICH_STORAGE_HOSTS must name at least one host"))
	}
	for _, r := range []struct{ name, value string }{
		{"PUBLIC_URL", c.PublicURL},
		{"OIDC_CLIENT_ID", c.ClientID},
		{"OIDC_CLIENT_SECRET", c.ClientSecret},
		{"DATABASE_URL", c.DatabaseURL},
	} {
		if r.value == "" {
			errs = append(errs, fmt.Errorf("ENTE_IMMICH_%s is required", r.name))
		}
	}
	if !validBasePath(c.BasePath) {
		errs = append(errs, errors.New("ENTE_IMMICH_BASE_PATH must be a path like /apps (lower-case letters, digits and dashes)"))
	}
	for _, p := range strings.Split(get("TRUSTED_PROXIES", ""), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			errs = append(errs, errors.New("ENTE_IMMICH_TRUSTED_PROXIES must be a comma-separated list of CIDR ranges"))
			break
		}
		c.TrustedProxies = append(c.TrustedProxies, prefix.Masked())
	}
	for _, r := range []struct{ name, value string }{{"PUBLIC_URL", c.PublicURL}, {"OIDC_ISSUER", c.Issuer}, {"API_PUBLIC_URL", c.APIPublicURL}} {
		if u, err := url.Parse(r.value); r.value != "" && (err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "") {
			errs = append(errs, fmt.Errorf("ENTE_IMMICH_%s must be an https:// address", r.name))
		}
	}
	if u, err := url.Parse(c.PublicURL); err == nil && u.Path != "" {
		errs = append(errs, errors.New("ENTE_IMMICH_PUBLIC_URL must be the host only (the path is ENTE_IMMICH_BASE_PATH)"))
	}
	// museum and the shown address are in the cluster: http is expected there.
	for _, r := range []struct{ name, value string }{{"ENTE_API", c.EnteAPI}, {"IMMICH_URL", c.ImmichURL}} {
		if u, err := url.Parse(r.value); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" {
			errs = append(errs, fmt.Errorf("ENTE_IMMICH_%s must be an http(s):// address", r.name))
		}
	}
	for _, r := range []struct{ name, value string }{{"LISTEN_PORT", c.Port}, {"API_PORT", c.APIPort}} {
		if !isPort(r.value) {
			errs = append(errs, fmt.Errorf("ENTE_IMMICH_%s must be a port number", r.name))
		}
	}
	if c.Port == c.APIPort {
		errs = append(errs, errors.New("ENTE_IMMICH_LISTEN_PORT and ENTE_IMMICH_API_PORT must differ"))
	}
	key, err := base64.StdEncoding.DecodeString(get("SEAL_KEY", ""))
	switch {
	case err != nil:
		errs = append(errs, errors.New("ENTE_IMMICH_SEAL_KEY is not standard base64"))
	case len(key) == 0:
		errs = append(errs, errors.New("ENTE_IMMICH_SEAL_KEY is required"))
	case len(key) != 32:
		errs = append(errs, errors.New("ENTE_IMMICH_SEAL_KEY must be 32 bytes"))
	}
	c.SealKey = key
	return c, errors.Join(errs...)
}

// validBasePath accepts /name or /name/name… (no trailing slash).
func validBasePath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || strings.Trim(seg, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
		n = n*10 + int(r-'0')
	}
	return n > 0 && n < 65536
}
