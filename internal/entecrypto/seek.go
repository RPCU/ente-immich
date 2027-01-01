package entecrypto

// Not copied from Ente: reading Ente's encrypted files from the middle.
//
// Ente encrypts files with libsodium's secretstream in chunks of
// PlainChunkSize bytes, each growing by XChaCha20Poly1305IetfABYTES. After
// each chunk the stream state moves on by the chunk's MAC (its last 16
// bytes) and a counter, so the state at chunk n follows from the header and
// the MACs of chunks 0 to n-1: those 16-byte tails are all a reader needs to
// start at chunk n. A wrong MAC only makes chunk n fail authentication, so
// nothing unauthenticated is ever returned.

import (
	"errors"
	"io"
)

const (
	// PlainChunkSize is how much of the file each encrypted chunk holds.
	PlainChunkSize = 4 << 20
	// CipherChunkSize is an encrypted chunk's size (the last may be shorter).
	CipherChunkSize = PlainChunkSize + XChaCha20Poly1305IetfABYTES
	// MACSize is the size of the tail of each chunk that moves the state on.
	MACSize = 16
)

// ErrTruncated means an encrypted file ended without its final chunk.
var ErrTruncated = errors.New("encrypted file is truncated")

// Chunks is the number of chunks of an encrypted file of cipherSize bytes.
func Chunks(cipherSize int64) int64 {
	return (cipherSize + CipherChunkSize - 1) / CipherChunkSize
}

// PlainSize is the decrypted size of an encrypted file of cipherSize bytes.
func PlainSize(cipherSize int64) (int64, error) {
	n := Chunks(cipherSize)
	last := cipherSize - (n-1)*CipherChunkSize
	if cipherSize <= 0 || last < XChaCha20Poly1305IetfABYTES {
		return 0, errors.New("not an encrypted file size")
	}
	return cipherSize - n*XChaCha20Poly1305IetfABYTES, nil
}

// NewDecryptorAt makes a decryptor positioned at chunk len(macs), where macs
// are the last MACSize bytes of each earlier encrypted chunk.
func NewDecryptorAt(key, header []byte, macs [][]byte) (Decryptor, error) {
	d, err := NewDecryptor(key, header)
	if err != nil {
		return nil, err
	}
	s := d.(*decryptor)
	for _, mac := range macs {
		if len(mac) != MACSize {
			return nil, invalidInput
		}
		xorBuf(s.nonce[cryptoSecretStreamXchacha20poly1305Counterbytes:], mac)
		bufInc(s.nonce[:cryptoSecretStreamXchacha20poly1305Counterbytes])
	}
	return d, nil
}

// StreamReader decrypts encrypted chunks read from r, the file's chunks from
// number first on, out of total chunks.
type StreamReader struct {
	r     io.Reader
	d     Decryptor
	chunk int64
	total int64
	buf   []byte
	plain []byte
	err   error
	// OnMAC, when set, learns each chunk's MAC as it is authenticated.
	OnMAC func(chunk int64, mac []byte)
}

// NewStreamReader decrypts from r, which starts at chunk first of total.
func NewStreamReader(r io.Reader, d Decryptor, first, total int64) *StreamReader {
	return &StreamReader{r: r, d: d, chunk: first, total: total, buf: make([]byte, CipherChunkSize)}
}

func (s *StreamReader) Read(p []byte) (int, error) {
	for len(s.plain) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		s.next()
	}
	n := copy(p, s.plain)
	s.plain = s.plain[n:]
	return n, nil
}

// next decrypts the next chunk into s.plain, or sets s.err.
func (s *StreamReader) next() {
	if s.chunk >= s.total {
		s.err = io.EOF
		return
	}
	n, err := io.ReadFull(s.r, s.buf)
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		if s.chunk != s.total-1 || n < XChaCha20Poly1305IetfABYTES {
			s.err = ErrTruncated
			return
		}
	} else if err != nil {
		s.err = err
		return
	}
	cipher := s.buf[:n]
	plain, tag, err := s.d.Pull(cipher)
	if err != nil {
		s.err = err
		return
	}
	// Ente only uses message chunks and one final chunk: push and rekey
	// tags, or a final tag before the end, are refused.
	last := s.chunk == s.total-1
	if (tag != TagMessage && tag != TagFinal) || last != (tag == TagFinal) || (!last && n != CipherChunkSize) {
		s.err = ErrTruncated
		return
	}
	if s.OnMAC != nil {
		s.OnMAC(s.chunk, append([]byte(nil), cipher[n-MACSize:]...))
	}
	s.chunk++
	s.plain = plain
	if last {
		s.err = io.EOF
	}
}
