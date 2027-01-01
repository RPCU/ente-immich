package ente

import (
	"context"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"sync"

	"github.com/kong/go-srp"

	"github.com/RPCU/ente-immich/internal/entecrypto"
)

// Login errors, shown to the person in plain words by the setup page.
var (
	ErrNoAccount      = errors.New("no Ente account uses this email")
	ErrWrongPassword  = errors.New("wrong master password")
	ErrEmailMFA       = errors.New("the account confirms logins by email, which the bridge can't do")
	ErrPasskey        = errors.New("the account uses a passkey as second factor, which the bridge can't do")
	ErrNeedTOTP       = errors.New("the account asks for a two-factor code")
	ErrWrongTOTP      = errors.New("wrong two-factor code")
	ErrUnsupportedKDF = errors.New("this account's password settings are not supported")
)

type srpAttributes struct {
	SRPUserID         string `json:"srpUserID"`
	SRPSalt           string `json:"srpSalt"`
	MemLimit          int    `json:"memLimit"`
	OpsLimit          int    `json:"opsLimit"`
	KekSalt           string `json:"kekSalt"`
	IsEmailMFAEnabled bool   `json:"isEmailMFAEnabled"`
}

type keyAttributes struct {
	KEKSalt                  string `json:"kekSalt"`
	EncryptedKey             string `json:"encryptedKey"`
	KeyDecryptionNonce       string `json:"keyDecryptionNonce"`
	PublicKey                string `json:"publicKey"`
	EncryptedSecretKey       string `json:"encryptedSecretKey"`
	SecretKeyDecryptionNonce string `json:"secretKeyDecryptionNonce"`
	MemLimit                 int    `json:"memLimit"`
	OpsLimit                 int    `json:"opsLimit"`
}

type authorization struct {
	ID                 int64          `json:"id"`
	KeyAttributes      *keyAttributes `json:"keyAttributes,omitempty"`
	EncryptedToken     string         `json:"encryptedToken,omitempty"`
	TwoFactorSessionID string         `json:"twoFactorSessionID"`
	PassKeySessionID   string         `json:"passkeySessionID"`
	SrpM2              *string        `json:"srpM2,omitempty"`
}

// Pending is a login waiting for its two-factor code. It holds the
// password-derived key: keep it in memory only, briefly, and Wipe it.
type Pending struct {
	mu        sync.Mutex
	sessionID string
	kek       []byte
}

// Wipe zeroes the key a pending login holds.
func (p *Pending) Wipe() {
	if p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		clear(p.kek)
		p.kek = nil
	}
}

// Login signs in to the Ente account of email with its master password, like
// Ente's apps do (SRP: the password never leaves this process), and decrypts
// the account's keys and session token. When the account asks for a
// two-factor code it returns ErrNeedTOTP and a Pending to finish with
// CompleteTOTP, so the password is never asked twice.
func (c *Client) Login(ctx context.Context, email, password string) (Secrets, *Pending, error) {
	var attrs struct {
		Attributes *srpAttributes `json:"attributes"`
	}
	err := c.call(ctx, http.MethodGet, "/users/srp/attributes", url.Values{"email": {email}}, "", nil, &attrs)
	var status *StatusError
	if errors.As(err, &status) && status.Code == http.StatusNotFound {
		return Secrets{}, nil, ErrNoAccount
	}
	if err != nil {
		return Secrets{}, nil, err
	}
	a := attrs.Attributes
	if a == nil || a.SRPUserID == "" || a.SRPSalt == "" {
		return Secrets{}, nil, errors.New("ente sent no login attributes")
	}
	if a.IsEmailMFAEnabled {
		return Secrets{}, nil, ErrEmailMFA
	}
	if !kdfSupported(a.MemLimit, a.OpsLimit) {
		return Secrets{}, nil, ErrUnsupportedKDF
	}
	kek, err := entecrypto.DeriveArgonKey(password, a.KekSalt, a.MemLimit, a.OpsLimit)
	if err != nil {
		return Secrets{}, nil, err
	}
	auth, err := c.srpSession(ctx, a, entecrypto.DeriveLoginKey(kek))
	if err != nil {
		clear(kek)
		return Secrets{}, nil, err
	}
	if auth.PassKeySessionID != "" {
		clear(kek)
		return Secrets{}, nil, ErrPasskey
	}
	if auth.TwoFactorSessionID != "" {
		return Secrets{}, &Pending{sessionID: auth.TwoFactorSessionID, kek: kek}, ErrNeedTOTP
	}
	defer clear(kek)
	s, err := decryptSecrets(auth, kek)
	return s, nil, err
}

// CompleteTOTP finishes a login with the account's two-factor code. A wrong
// code returns ErrWrongTOTP and p stays usable for another try.
func (c *Client) CompleteTOTP(ctx context.Context, p *Pending, code string) (Secrets, error) {
	if p == nil {
		return Secrets{}, errors.New("no login is waiting for a code")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.kek) == 0 {
		return Secrets{}, errors.New("no login is waiting for a code")
	}
	var auth authorization
	err := c.call(ctx, http.MethodPost, "/users/two-factor/verify", nil, "", map[string]string{"sessionID": p.sessionID, "code": code}, &auth)
	var status *StatusError
	if errors.As(err, &status) && status.Code >= 400 && status.Code < 500 {
		return Secrets{}, ErrWrongTOTP
	}
	if err != nil {
		return Secrets{}, err
	}
	return decryptSecrets(&auth, p.kek)
}

// Bounds on the Argon2 settings museum asks for: Ente's strongest
// ("sensitive") is 1 GiB × 4 passes. Anything above would let a museum
// answer exhaust the bridge's memory or CPU.
const (
	maxMemLimit = 1 << 30
	maxOpsLimit = 16
	maxWork     = 4 << 30 // memLimit × opsLimit
)

func kdfSupported(memLimit, opsLimit int) bool {
	return memLimit >= 1024 && opsLimit >= 1 && memLimit <= maxMemLimit && opsLimit <= maxOpsLimit &&
		int64(memLimit)*int64(opsLimit) <= maxWork
}

// srpSession proves the password to museum without sending it, and checks
// museum's proof back when it sends one.
func (c *Client) srpSession(ctx context.Context, a *srpAttributes, loginKey []byte) (*authorization, error) {
	salt, err := base64.StdEncoding.DecodeString(a.SRPSalt)
	if err != nil {
		return nil, errors.New("ente sent a malformed SRP salt")
	}
	client := srp.NewClient(srp.GetParams(4096), salt, []byte(a.SRPUserID), loginKey, srp.GenKey())
	var session struct {
		SessionID string `json:"sessionID"`
		SRPB      string `json:"srpB"`
	}
	body := map[string]string{"srpUserID": a.SRPUserID, "srpA": base64.StdEncoding.EncodeToString(client.ComputeA())}
	if err := c.call(ctx, http.MethodPost, "/users/srp/create-session", nil, "", body, &session); err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(session.SRPB)
	if err != nil || session.SessionID == "" {
		return nil, errors.New("ente sent a malformed SRP session")
	}
	params := srp.GetParams(4096)
	if new(big.Int).Mod(new(big.Int).SetBytes(b), params.N).Sign() == 0 {
		return nil, errors.New("ente sent an invalid SRP value")
	}
	client.SetB(b)
	var auth authorization
	body = map[string]string{"srpUserID": a.SRPUserID, "sessionID": session.SessionID, "srpM1": base64.StdEncoding.EncodeToString(client.ComputeM1())}
	err = c.call(ctx, http.MethodPost, "/users/srp/verify-session", nil, "", body, &auth)
	var status *StatusError
	if errors.As(err, &status) && (status.Code == http.StatusUnauthorized || status.Code == http.StatusForbidden) {
		return nil, ErrWrongPassword
	}
	if err != nil {
		return nil, err
	}
	if auth.SrpM2 != nil {
		m2, err := base64.StdEncoding.DecodeString(*auth.SrpM2)
		if err != nil || client.CheckM2(m2) != nil {
			return nil, errors.New("ente's SRP proof is wrong")
		}
	}
	return &auth, nil
}

// decryptSecrets opens the master key with the password-derived key, the
// secret key with the master key, and the session token with the key pair.
func decryptSecrets(auth *authorization, kek []byte) (Secrets, error) {
	k := auth.KeyAttributes
	if k == nil || auth.EncryptedToken == "" {
		return Secrets{}, errors.New("ente sent no keys: log in once with an Ente app first")
	}
	masterKey, err := entecrypto.SecretBoxOpenBase64(k.EncryptedKey, k.KeyDecryptionNonce, kek)
	if err != nil {
		return Secrets{}, ErrWrongPassword
	}
	secretKey, err := entecrypto.SecretBoxOpenBase64(k.EncryptedSecretKey, k.SecretKeyDecryptionNonce, masterKey)
	if err != nil {
		return Secrets{}, errors.New("the account's secret key can't be decrypted")
	}
	publicKey, err1 := base64.StdEncoding.DecodeString(k.PublicKey)
	sealed, err2 := base64.StdEncoding.DecodeString(auth.EncryptedToken)
	if err1 != nil || err2 != nil {
		return Secrets{}, errors.New("ente sent malformed keys")
	}
	token, err := entecrypto.SealedBoxOpen(sealed, publicKey, secretKey)
	if err != nil || len(token) == 0 {
		return Secrets{}, errors.New("the session token can't be decrypted")
	}
	return Secrets{UserID: auth.ID, Token: token, MasterKey: masterKey, SecretKey: secretKey, PublicKey: publicKey}, nil
}
