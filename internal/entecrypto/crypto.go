// Copied from github.com/ente/ente cli/internal/crypto/crypto.go and
// crypto_native.go at commit d7115b1ee4e7a98908d029923ed864e3328ae2b9
// (AGPL-3.0), trimmed to what the bridge needs: no file helpers, errors that
// never quote the data. Keep in step with Ente when its formats change.

// Package entecrypto is Ente's client-side cryptography (libsodium formats in
// pure Go): key derivation, secretbox, sealed box and secretstream.
package entecrypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/minio/blake2b-simd"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
)

const (
	loginSubKeyLen     = 32
	loginSubKeyID      = 1
	loginSubKeyContext = "loginctx"

	cryptoKDFBlake2bBytesMin              = 16
	cryptoKDFBlake2bBytesMax              = 64
	cryptoGenerichashBlake2bSaltBytes     = 16
	cryptoGenerichashBlake2bPersonalBytes = 16
	// BoxSealBytes is 32 for the ephemeral public key + 16 for the MAC.
	BoxSealBytes = 48
)

// ErrOpenBox means a box could not be opened: wrong key or damaged data.
var ErrOpenBox = errors.New("failed to open box")

// DeriveArgonKey is libsodium's crypto_pwhash (Argon2id) with Ente's limits;
// salt is standard base64.
func DeriveArgonKey(password, salt string, memLimit, opsLimit int) ([]byte, error) {
	if memLimit < 1024 || opsLimit < 1 {
		return nil, fmt.Errorf("invalid memory or operation limits")
	}
	saltBytes, err := base64.StdEncoding.DecodeString(salt)
	if err != nil {
		return nil, errors.New("invalid salt")
	}
	return argon2.IDKey([]byte(password), saltBytes, uint32(opsLimit), uint32(memLimit/1024), 1, 32), nil
}

// DeriveLoginKey is the SRP password Ente derives from the key-encryption key.
func DeriveLoginKey(keyEncKey []byte) []byte {
	subKey, _ := deriveSubKey(keyEncKey, loginSubKeyContext, loginSubKeyID, loginSubKeyLen)
	return subKey[:16]
}

// deriveSubKey is libsodium's crypto_kdf_derive_from_key (BLAKE2b with salt
// and personalisation).
func deriveSubKey(masterKey []byte, context string, subKeyID uint64, subKeyLength uint32) ([]byte, error) {
	if subKeyLength < cryptoKDFBlake2bBytesMin || subKeyLength > cryptoKDFBlake2bBytesMax {
		return nil, fmt.Errorf("subKeyLength out of bounds")
	}
	ctxPadded := make([]byte, cryptoGenerichashBlake2bPersonalBytes)
	copy(ctxPadded, []byte(context))
	salt := make([]byte, cryptoGenerichashBlake2bSaltBytes)
	binary.LittleEndian.PutUint64(salt, subKeyID)
	hasher, err := blake2b.New(&blake2b.Config{Size: uint8(subKeyLength), Key: masterKey, Salt: salt, Person: ctxPadded})
	if err != nil {
		return nil, err
	}
	hasher.Write(nil)
	return hasher.Sum(nil), nil
}

// DecryptChaChaBase64 opens a one-chunk secretstream (metadata, magic
// metadata): data and header are standard base64.
func DecryptChaChaBase64(data string, key []byte, header string) ([]byte, error) {
	dataBytes, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, errors.New("invalid base64 data")
	}
	headerBytes, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		return nil, errors.New("invalid header")
	}
	return DecryptChaCha20poly1305(dataBytes, key, headerBytes)
}

// DecryptChaCha20poly1305 opens a one-chunk secretstream (metadata,
// thumbnails).
func DecryptChaCha20poly1305(data, key, header []byte) ([]byte, error) {
	decryptor, err := NewDecryptor(key, header)
	if err != nil {
		return nil, err
	}
	decoded, tag, err := decryptor.Pull(data)
	if err != nil {
		return nil, err
	}
	if tag != TagFinal {
		return nil, errors.New("invalid tag")
	}
	return decoded, nil
}

// EncryptChaCha20poly1305 makes a one-chunk secretstream: how Ente encrypts
// metadata, magic metadata and thumbnails (libsodium.ts encryptBlob).
func EncryptChaCha20poly1305(data, key []byte) (encrypted, header []byte, err error) {
	encryptor, header, err := NewEncryptor(key)
	if err != nil {
		return nil, nil, err
	}
	encrypted, err = encryptor.Push(data, TagFinal)
	return encrypted, header, err
}

// SecretBoxOpenBase64 is SecretBoxOpen with standard base64 inputs.
func SecretBoxOpenBase64(cipher, nonce string, key []byte) ([]byte, error) {
	c, err1 := base64.StdEncoding.DecodeString(cipher)
	n, err2 := base64.StdEncoding.DecodeString(nonce)
	if err1 != nil || err2 != nil {
		return nil, ErrOpenBox
	}
	return SecretBoxOpen(c, n, key)
}

// SecretBoxSeal is libsodium's crypto_secretbox_easy with a random nonce:
// how Ente seals collection and file keys (libsodium.ts encryptBox).
func SecretBoxSeal(msg, k []byte) (cipher, nonce []byte, err error) {
	if len(k) != 32 {
		return nil, nil, errors.New("secretbox key must be 32 bytes")
	}
	var n [24]byte
	var key [32]byte
	if _, err := rand.Read(n[:]); err != nil {
		return nil, nil, err
	}
	copy(key[:], k)
	return secretbox.Seal(nil, msg, &n, &key), n[:], nil
}

// SecretBoxSealBase64 is SecretBoxSeal with standard base64 outputs.
func SecretBoxSealBase64(msg, k []byte) (cipher, nonce string, err error) {
	c, n, err := SecretBoxSeal(msg, k)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(c), base64.StdEncoding.EncodeToString(n), nil
}

// SecretBoxOpen is libsodium's crypto_secretbox_open_easy.
func SecretBoxOpen(c, n, k []byte) ([]byte, error) {
	if len(n) != 24 || len(k) != 32 {
		return nil, ErrOpenBox
	}
	var nonce [24]byte
	var key [32]byte
	copy(nonce[:], n)
	copy(key[:], k)
	decrypted, ok := secretbox.Open(nil, c, &nonce, &key)
	if !ok {
		return nil, ErrOpenBox
	}
	return decrypted, nil
}

// SealedBoxOpen is libsodium's crypto_box_seal_open for the key pair
// (publicKey, secretKey).
func SealedBoxOpen(cipherText, publicKey, secretKey []byte) ([]byte, error) {
	if len(cipherText) < BoxSealBytes || len(publicKey) != 32 || len(secretKey) != 32 {
		return nil, ErrOpenBox
	}
	var pub, sec [32]byte
	copy(pub[:], publicKey)
	copy(sec[:], secretKey)
	decrypted, ok := box.OpenAnonymous(nil, cipherText, &pub, &sec)
	if !ok {
		return nil, ErrOpenBox
	}
	return decrypted, nil
}
