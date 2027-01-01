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

// ErrSeekTooFar means a seek would need too many small downloads first.
var ErrSeekTooFar = errors.New("seek too far into an unread file")

// MaxMACFetches bounds the 16-byte downloads one seek may need.
const MaxMACFetches = 1000

// SeekCost is how many MAC downloads reading from offset needs.
func (f *File) SeekCost(offset int64) int64 {
	chunk := offset / entecrypto.PlainChunkSize
	return max(0, chunk-int64(len(f.lib.macs.get(f.photo.ID, chunk))))
}

// start downloads from the chunk holding f.pos on.
func (f *File) start() error {
	chunk := f.pos / entecrypto.PlainChunkSize
	if f.SeekCost(f.pos) > MaxMACFetches {
		return ErrSeekTooFar
	}
	known := f.lib.macs.get(f.photo.ID, chunk)
	fetched, err := f.lib.fetchMACs(f.ctx, f.url, int64(len(known)), chunk)
	if err != nil {
		return err
	}
	macs := append(append([][]byte{}, known...), fetched...)
	d, err := entecrypto.NewDecryptorAt(f.photo.Key, f.photo.FileHeader, macs)
	if err != nil {
		return err
	}
	body, _, err := f.lib.museum.Open(f.ctx, f.url, chunk*entecrypto.CipherChunkSize, -1)
	if err != nil {
		return err
	}
	s := entecrypto.NewStreamReader(body, d, chunk, entecrypto.Chunks(f.cipherSize))
	id, base := f.photo.ID, int64(len(known))
	// Fetched MACs are unauthenticated until the chunk after them opens:
	// only then are they remembered, with each authenticated chunk's.
	s.OnMAC = func(n int64, mac []byte) {
		for i, m := range fetched {
			f.lib.macs.put(id, base+int64(i), m)
		}
		fetched = nil
		f.lib.macs.put(id, n, mac)
	}
	f.body, f.reader = body, &dropOnError{r: s, drop: func() { f.lib.macs.drop(id) }}
	skip := f.pos - chunk*entecrypto.PlainChunkSize
	if _, err := io.CopyN(io.Discard, f.reader, skip); err != nil {
		f.closeBody()
		return err
	}
	return nil
}

// dropOnError forgets a file's MACs when its decryption fails.
type dropOnError struct {
	r    io.Reader
	drop func()
}

func (d *dropOnError) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		d.drop()
	}
	return n, err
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

func (c *macCache) drop(id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.files, id)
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

// fetchMACs downloads the MACs of chunks from to to-1 (16 bytes each).
// They are not authenticated: the caller only trusts them once the next
// chunk decrypts.
func (l *Library) fetchMACs(ctx context.Context, url string, from, to int64) ([][]byte, error) {
	var macs [][]byte
	for i := from; i < to; i++ {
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
		macs = append(macs, mac)
	}
	return macs, nil
}

// Live photo limits: the zip is read whole (into memory) to take its image
// out, so it is bounded, and so is what it expands to.
var (
	maxLivePhoto          int64 = 50 << 20
	maxLiveEntries              = 16
	liveEntry                   = regexp.MustCompile(`^image(\.[a-zA-Z0-9]{1,16})?$`)
	errLiveTooLarge             = errors.New("the live photo is too large")
	errLiveTooManyEntries       = errors.New("the live photo has too many parts")
)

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
		return nil, "", errLiveTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, maxLivePhoto))
	if err != nil {
		return nil, "", err
	}
	archive, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, "", err
	}
	if len(archive.File) > maxLiveEntries {
		return nil, "", errLiveTooManyEntries
	}
	for _, e := range archive.File {
		m := liveEntry.FindStringSubmatch(e.Name)
		if m == nil {
			continue
		}
		if e.UncompressedSize64 > uint64(maxLivePhoto) {
			return nil, "", errLiveTooLarge
		}
		r, err := e.Open()
		if err != nil {
			return nil, "", err
		}
		img, err := io.ReadAll(io.LimitReader(r, maxLivePhoto+1))
		r.Close()
		if err != nil {
			return nil, "", errors.New("the live photo's image can't be read")
		}
		if int64(len(img)) > maxLivePhoto {
			return nil, "", errLiveTooLarge
		}
		return img, m[1], nil
	}
	return nil, "", errors.New("the live photo has no image")
}
