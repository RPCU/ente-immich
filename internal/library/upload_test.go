package library

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/RPCU/ente-immich/internal/entecrypto"
)

// Spool encrypts in Ente's chunks, the last tagged final, whatever the size
// (exact multiples of the chunk size included), and reads back as sent.
func TestSpoolChunks(t *testing.T) {
	for _, size := range []int{1, 100, entecrypto.PlainChunkSize - 1, entecrypto.PlainChunkSize, entecrypto.PlainChunkSize + 1, 2 * entecrypto.PlainChunkSize} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i * 7)
		}
		sp, err := Spool(bytes.NewReader(data), t.TempDir(), 0)
		if err != nil {
			t.Fatalf("%d: %v", size, err)
		}
		chunks := (size + entecrypto.PlainChunkSize - 1) / entecrypto.PlainChunkSize
		if sp.Size() != int64(size) || sp.cipherSize != int64(size+chunks*entecrypto.XChaCha20Poly1305IetfABYTES) {
			t.Errorf("%d: sizes %d %d", size, sp.Size(), sp.cipherSize)
		}
		r, err := sp.plain()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("%d: read back %d bytes, %v", size, len(got), err)
		}
		sp.Close()
	}
}

func TestSpoolLimits(t *testing.T) {
	dir := t.TempDir()
	if _, err := Spool(bytes.NewReader(nil), dir, 0); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty: %v", err)
	}
	if _, err := Spool(bytes.NewReader(make([]byte, 1001)), dir, 1000); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	if sp, err := Spool(bytes.NewReader(make([]byte, 1000)), dir, 1000); err != nil {
		t.Errorf("at the limit: %v", err)
	} else {
		sp.Close()
	}
	// Nothing is left in the directory, even while a spool is open.
	sp, _ := Spool(bytes.NewReader([]byte("x")), dir, 0)
	defer sp.Close()
	if entries, _ := readDir(dir); len(entries) != 0 {
		t.Errorf("left behind: %v", entries)
	}
}

func readDir(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}
