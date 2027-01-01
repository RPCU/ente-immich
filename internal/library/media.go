package library

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"sync"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/entecrypto"
)

// Thumbnail returns a photo's decrypted thumbnail (JPEG).
func (l *Library) Thumbnail(ctx context.Context, id int64) ([]byte, error) {
	item, err := l.Photo(id)
	if err != nil {
		return nil, err
	}
	enc, err := l.museum.Thumbnail(ctx, l.secrets, id)
	if err != nil {
		return nil, err
	}
	return entecrypto.DecryptChaCha20poly1305(enc, item.Key, item.ThumbHeader)
}

// File is a photo's decrypted original, read from storage as it is read, and
// seekable (a seek starts a new download at the right chunk).
type File struct {
	lib   *Library
	ctx   context.Context
	photo ente.Photo
	url   string
	// cipherSize and size are the encrypted and decrypted sizes.
	cipherSize, size int64
	pos              int64
	body             io.Closer
	reader           io.Reader
}

// Open opens a photo's original for reading. The caller closes it.
func (l *Library) Open(ctx context.Context, id int64) (*File, error) {
	item, err := l.Photo(id)
	if err != nil {
		return nil, err
	}
	u, err := l.museum.FileURL(ctx, l.secrets, id)
	if err != nil {
		return nil, err
	}
	// One byte tells the size.
	body, total, err := l.museum.Open(ctx, u, 0, 0)
	if err != nil {
		return nil, err
	}
	body.Close()
	size, err := entecrypto.PlainSize(total)
	if err != nil {
		return nil, err
	}
	return &File{lib: l, ctx: ctx, photo: item.Photo, url: u, cipherSize: total, size: size}, nil
}

// Size is the decrypted size.
func (f *File) Size() int64 { return f.size }

// Seek implements io.Seeker.
func (f *File) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += f.pos
	case io.SeekEnd:
		offset += f.size
	}
	if offset < 0 {
		return 0, errors.New("negative position")
	}
	if offset != f.pos {
		f.closeBody()
		f.pos = offset
	}
	return offset, nil
}

func (f *File) Read(p []byte) (int, error) {
	if f.pos >= f.size {
		return 0, io.EOF
	}
	if f.reader == nil {
		if err := f.start(); err != nil {
			return 0, err
		}
	}
	n, err := f.reader.Read(p)
	f.pos += int64(n)
	return n, err
}

// start downloads from the chunk holding f.pos on.
func (f *File) start() error {
	chunk := f.pos / entecrypto.PlainChunkSize
	macs, err := f.lib.chunkMACs(f.ctx, f.photo.ID, f.url, chunk)
	if err != nil {
		return err
	}
	d, err := entecrypto.NewDecryptorAt(f.photo.Key, f.photo.FileHeader, macs)
	if err != nil {
		return err
	}
	body, _, err := f.lib.museum.Open(f.ctx, f.url, chunk*entecrypto.CipherChunkSize, -1)
	if err != nil {
		return err
	}
	s := entecrypto.NewStreamReader(body, d, chunk, entecrypto.Chunks(f.cipherSize))
	id := f.photo.ID
	s.OnMAC = func(n int64, mac []byte) { f.lib.macs.put(id, n, mac) }
	skip := f.pos - chunk*entecrypto.PlainChunkSize
	if _, err := io.CopyN(io.Discard, s, skip); err != nil {
		body.Close()
		return err
	}
	f.body, f.reader = body, s
	return nil
}

func (f *File) closeBody() {
	if f.body != nil {
		f.body.Close()
	}
	f.body, f.reader = nil, nil
}

// Close stops the download.
func (f *File) Close() error {
	f.closeBody()
	return nil
}

// macCache remembers the MACs of the chunks of recently read files, so a
// seek into a large video needs no download of what comes before.
type macCache struct {
	mu    sync.Mutex
	files map[int64][][]byte
}

// maxMACFiles bounds the cache (each file costs 16 bytes per 4 MiB).
const maxMACFiles = 256

func (c *macCache) get(id, n int64) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.files[id]
	if int64(len(m)) < n {
		return m
	}
	return m[:n:n]
}

func (c *macCache) put(id, n int64, mac []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.files[id]
	if !ok && len(c.files) >= maxMACFiles {
		for k := range c.files {
			delete(c.files, k) // any one: a miss only costs small downloads
			break
		}
	}
	if int64(len(m)) == n {
		c.files[id] = append(m, mac)
	}
}

// chunkMACs returns the MACs of chunks 0 to n-1, fetching the unknown ones
// (16 bytes each) from storage.
func (l *Library) chunkMACs(ctx context.Context, id int64, url string, n int64) ([][]byte, error) {
	macs := l.macs.get(id, n)
	for i := int64(len(macs)); i < n; i++ {
		end := (i+1)*entecrypto.CipherChunkSize - 1
		body, _, err := l.museum.Open(ctx, url, end-entecrypto.MACSize+1, end)
		if err != nil {
			return nil, err
		}
		mac := make([]byte, entecrypto.MACSize)
		_, err = io.ReadFull(body, mac)
		body.Close()
		if err != nil {
			return nil, err
		}
		l.macs.put(id, i, mac)
		macs = append(macs, mac)
	}
	return macs, nil
}

// maxLivePhoto bounds a live photo's zip, read whole to take its image out.
const maxLivePhoto = 200 << 20

var liveEntry = regexp.MustCompile(`^image(\.[a-zA-Z0-9]{1,16})?$`)

// ErrNotLive means the photo is not a live photo.
var ErrNotLive = errors.New("not a live photo")

// LiveImage returns the still image of a live photo (Ente keeps the image and
// the video in one zip) and its extension.
func (l *Library) LiveImage(ctx context.Context, id int64) ([]byte, string, error) {
	f, err := l.Open(ctx, id)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	if f.photo.FileType != ente.FileTypeLive {
		return nil, "", ErrNotLive
	}
	if f.size > maxLivePhoto {
		return nil, "", errors.New("the live photo is too large")
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, "", err
	}
	archive, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, "", err
	}
	for _, e := range archive.File {
		m := liveEntry.FindStringSubmatch(e.Name)
		if m == nil || e.UncompressedSize64 > maxLivePhoto {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return nil, "", err
		}
		img, err := io.ReadAll(io.LimitReader(r, maxLivePhoto+1))
		r.Close()
		if err != nil || len(img) > maxLivePhoto {
			return nil, "", errors.New("the live photo's image can't be read")
		}
		return img, m[1], nil
	}
	return nil, "", errors.New("the live photo has no image")
}
