package entecrypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"testing"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
)

func key() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}

func TestSecretBoxRoundTrip(t *testing.T) {
	k := key()
	var n [24]byte
	var kk [32]byte
	_, _ = rand.Read(n[:])
	copy(kk[:], k)
	sealed := secretbox.Seal(nil, []byte("master key"), &n, &kk)
	got, err := SecretBoxOpenBase64(base64.StdEncoding.EncodeToString(sealed), base64.StdEncoding.EncodeToString(n[:]), k)
	if err != nil || string(got) != "master key" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := SecretBoxOpen(sealed, n[:], key()); err == nil {
		t.Error("opened with the wrong key")
	}
}

func TestSealedBoxRoundTrip(t *testing.T) {
	pub, sec, _ := box.GenerateKey(rand.Reader)
	sealed, _ := box.SealAnonymous(nil, []byte("token"), pub, rand.Reader)
	got, err := SealedBoxOpen(sealed, pub[:], sec[:])
	if err != nil || string(got) != "token" {
		t.Fatalf("%q %v", got, err)
	}
	_, other, _ := box.GenerateKey(rand.Reader)
	if _, err := SealedBoxOpen(sealed, pub[:], other[:]); err == nil {
		t.Error("opened with the wrong key")
	}
	if _, err := SealedBoxOpen(sealed, pub[:5], sec[:]); err == nil {
		t.Error("accepted a short key")
	}
}

func TestChaChaRoundTrip(t *testing.T) {
	k := key()
	enc, header, err := EncryptChaCha20poly1305([]byte(`{"title":"a.jpg"}`), k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptChaCha20poly1305(enc, k, header)
	if err != nil || string(got) != `{"title":"a.jpg"}` {
		t.Fatalf("%q %v", got, err)
	}
	enc[3] ^= 1
	if _, err := DecryptChaCha20poly1305(enc, k, header); err == nil {
		t.Error("accepted a tampered message")
	}
}

// stream encrypts like Ente: PlainChunkSize chunks, the last final.
func stream(t *testing.T, data, k []byte) ([]byte, []byte) {
	enc, header, err := NewEncryptor(k)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for {
		n := min(len(data), PlainChunkSize)
		tag := byte(TagMessage)
		if n == len(data) {
			tag = TagFinal
		}
		c, _ := enc.Push(data[:n], tag)
		out.Write(c)
		data = data[n:]
		if tag == TagFinal {
			return out.Bytes(), header
		}
	}
}

func TestStreamReaderFromEveryChunk(t *testing.T) {
	k := key()
	plain := make([]byte, 2*PlainChunkSize+1234)
	_, _ = rand.Read(plain)
	cipher, header := stream(t, plain, k)
	size, err := PlainSize(int64(len(cipher)))
	if err != nil || size != int64(len(plain)) || Chunks(int64(len(cipher))) != 3 {
		t.Fatalf("size %d chunks %d %v", size, Chunks(int64(len(cipher))), err)
	}
	var macs [][]byte
	for i := int64(0); i < 3; i++ {
		d, err := NewDecryptorAt(k, header, macs)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(NewStreamReader(bytes.NewReader(cipher[i*CipherChunkSize:]), d, i, 3))
		if err != nil || !bytes.Equal(got, plain[i*PlainChunkSize:]) {
			t.Fatalf("from chunk %d: %d bytes, %v", i, len(got), err)
		}
		end := min((i+1)*CipherChunkSize, int64(len(cipher)))
		macs = append(macs, cipher[end-MACSize:end])
	}
}

func TestStreamReaderRefusesTruncationAndBadMACs(t *testing.T) {
	k := key()
	plain := make([]byte, PlainChunkSize+10)
	cipher, header := stream(t, plain, k)
	d, _ := NewDecryptor(k, header)
	// Cut after the first chunk: the final chunk is missing.
	if _, err := io.ReadAll(NewStreamReader(bytes.NewReader(cipher[:CipherChunkSize]), d, 0, 2)); !errors.Is(err, ErrTruncated) {
		t.Errorf("truncated: %v", err)
	}
	// Starting at chunk 1 with a wrong MAC for chunk 0 fails authentication.
	d, _ = NewDecryptorAt(k, header, [][]byte{make([]byte, MACSize)})
	if _, err := io.ReadAll(NewStreamReader(bytes.NewReader(cipher[CipherChunkSize:]), d, 1, 2)); err == nil {
		t.Error("decrypted with a wrong MAC")
	}
}

func TestStreamReaderRefusesOtherTags(t *testing.T) {
	k := key()
	for _, tag := range []byte{TagPush, TagRekey, TagFinal} {
		enc, header, _ := NewEncryptor(k)
		first, _ := enc.Push(make([]byte, PlainChunkSize), tag)
		last, _ := enc.Push([]byte("end"), TagFinal)
		d, _ := NewDecryptor(k, header)
		cipher := append(first, last...)
		if _, err := io.ReadAll(NewStreamReader(bytes.NewReader(cipher), d, 0, 2)); err == nil {
			t.Errorf("tag %d mid-stream accepted", tag)
		}
	}
}
