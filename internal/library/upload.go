package library

// Uploads, encrypted the way Ente's web app encrypts them
// (web/packages/gallery/services/upload/upload-service.ts at commit
// d7115b1ee4e7a98908d029923ed864e3328ae2b9): a new file key; the content in
// secretstream chunks of 4 MiB; the thumbnail, metadata and public magic
// metadata each as one secretstream chunk; the content hash is BLAKE2b-512
// of the original, standard base64 (libsodium.ts chunkHashFinal). The file
// goes to the person's Uncategorized collection.
//
// The encrypted content is spooled to a private temporary file (never held
// in memory): museum's upload address is signed for the content's length
// and MD5, known only at the end.

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/minio/blake2b-simd"

	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/entecrypto"
	"github.com/RPCU/ente-immich/internal/media"
)

// MaxUpload is the largest file the bridge uploads (Garage takes single
// uploads up to 5 GiB; museum's own limit is 10 GiB).
const MaxUpload = 4 << 30

var (
	// ErrTooLarge means the upload is over MaxUpload.
	ErrTooLarge = errors.New("the file is too large")
	// ErrEmpty means the upload has no content.
	ErrEmpty = errors.New("the file is empty")
)

// Spooled is an upload's content, encrypted in a temporary file. Close it.
type Spooled struct {
	f           *os.File
	key, header []byte
	size        int64 // plain
	cipherSize  int64
	md5         string // of the encrypted content, base64
	hash        string // Ente's content hash
	head        []byte // the first bytes, for the kind and EXIF
	max         int64
}

// Spool encrypts r with a new file key into a temporary file in dir
// (os.TempDir() when ""), refusing more than max bytes (ErrTooLarge).
func Spool(r io.Reader, dir string, limit int64) (*Spooled, error) {
	if limit <= 0 || limit > MaxUpload {
		limit = MaxUpload
	}
	f, err := os.CreateTemp(dir, "upload-*")
	if err != nil {
		return nil, err
	}
	// Unlinked at once where the system allows it: nothing stays behind,
	// even if the bridge stops mid-upload.
	_ = os.Remove(f.Name())
	sp := &Spooled{f: f, key: entecrypto.NewStreamKey(), max: limit}
	if err := sp.fill(r); err != nil {
		sp.Close()
		return nil, err
	}
	return sp, nil
}

func (sp *Spooled) fill(r io.Reader) error {
	enc, header, err := entecrypto.NewEncryptor(sp.key)
	if err != nil {
		return err
	}
	sp.header = header
	sum, digest := blake2b.New512(), md5.New()
	out := io.MultiWriter(sp.f, digest)
	buf := make([]byte, entecrypto.PlainChunkSize)
	next := make([]byte, 1)
	pending := false // next holds one byte already read
	for {
		n := 0
		if pending {
			buf[0], n = next[0], 1
		}
		m, err := io.ReadFull(r, buf[n:])
		n += m
		final := false
		switch {
		case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
			final = true
		case err != nil:
			return err
		default:
			// A full chunk: peek one byte to know whether it is the last.
			k, err := io.ReadFull(r, next)
			switch {
			case k == 1:
				pending = true
			case errors.Is(err, io.EOF):
				final = true
			default:
				return err
			}
		}
		sp.size += int64(n)
		if sp.size > sp.max {
			return ErrTooLarge
		}
		if sp.size == 0 {
			return ErrEmpty
		}
		if len(sp.head) < media.HeadSize {
			sp.head = append(sp.head, buf[:min(n, media.HeadSize-len(sp.head))]...)
		}
		sum.Write(buf[:n])
		tag := byte(entecrypto.TagMessage)
		if final {
			tag = entecrypto.TagFinal
		}
		c, err := enc.Push(buf[:n], tag)
		if err != nil {
			return err
		}
		if _, err := out.Write(c); err != nil {
			return err
		}
		sp.cipherSize += int64(len(c))
		if final {
			sp.md5 = b64(digest.Sum(nil))
			sp.hash = b64(sum.Sum(nil))
			return nil
		}
	}
}

// Close removes the temporary file.
func (sp *Spooled) Close() {
	_ = sp.f.Close()
	_ = os.Remove(sp.f.Name())
}

// Size is the content's size.
func (sp *Spooled) Size() int64 { return sp.size }

// plain reads the content back, decrypted.
func (sp *Spooled) plain() (io.Reader, error) {
	if _, err := sp.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	d, err := entecrypto.NewDecryptor(sp.key, sp.header)
	if err != nil {
		return nil, err
	}
	return entecrypto.NewStreamReader(sp.f, d, 0, entecrypto.Chunks(sp.cipherSize)), nil
}

// Upload is what an app says about an upload.
type Upload struct {
	Name string
	// Created and Modified are the file's times on the device; Created is
	// the photo's date unless its EXIF has one.
	Created, Modified  time.Time
	Favorite, Archived bool
}

// Commit uploads spooled content as a new photo of the person's, unless
// they already have the same content: then it returns that photo's id and
// duplicate true.
func (l *Library) Commit(ctx context.Context, sp *Spooled, u Upload) (id int64, duplicate bool, err error) {
	if id := l.ownHash(sp.hash); id != 0 {
		return id, true, nil
	}
	video := media.IsVideo(u.Name, sp.head)
	var exif media.EXIF
	if !video {
		exif, _ = media.ReadEXIF(sp.head)
	}
	thumb := media.Placeholder()
	if !video {
		thumb = media.Thumbnail(sp.head, sp.size, sp.plain)
	}

	taken := u.Created
	if !exif.Taken.IsZero() && (exif.HasOffset || taken.IsZero()) {
		taken = exif.Taken
	}
	if taken.IsZero() {
		taken = time.Now()
	}
	modified := u.Modified
	if modified.IsZero() {
		modified = taken
	}
	fileType := ente.FileTypeImage
	if video {
		fileType = ente.FileTypeVideo
	}
	// Metadata as upload-service.ts extractImageOrVideoMetadata makes it.
	meta := map[string]any{
		"title": u.Name, "creationTime": taken.UnixMicro(), "modificationTime": modified.UnixMicro(),
		"fileType": fileType, "hash": sp.hash,
	}
	if exif.Lat != nil {
		meta["latitude"], meta["longitude"] = *exif.Lat, *exif.Lng
	}
	if thumb.Placeholder {
		meta["hasStaticThumbnail"] = true
	}
	public := map[string]any{}
	if thumb.Width > 0 {
		public["w"], public["h"] = thumb.Width, thumb.Height
	}
	if exif.Local != "" {
		public["dateTime"] = exif.Local
		if exif.Offset != "" {
			public["offsetTime"] = exif.Offset
		}
	}

	thumbObj, err := l.putBlob(ctx, thumb.JPEG, sp.key)
	if err != nil {
		return 0, false, err
	}
	fileObj, err := l.putSpooled(ctx, sp)
	if err != nil {
		return 0, false, err
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return 0, false, err
	}
	encMeta, metaHeader, err := entecrypto.EncryptChaCha20poly1305(metaJSON, sp.key)
	if err != nil {
		return 0, false, err
	}
	nf := ente.NewFile{
		File:      fileObj,
		Thumbnail: thumbObj,
		Metadata:  ente.FileAttributes{EncryptedData: b64(encMeta), DecryptionHeader: b64(metaHeader)},
	}
	if len(public) > 0 {
		m, err := sealMagic(ente.Magic{}, public, sp.key)
		if err != nil {
			return 0, false, err
		}
		nf.PublicMagicMetadata = &m
	}

	if err := l.lockWrite(); err != nil {
		return 0, false, err
	}
	created, err := l.createFile(ctx, nf, sp.key)
	l.writeMu.Unlock()
	if err != nil {
		return 0, false, err
	}
	if u.Favorite {
		if err := l.SetFavorite(ctx, []int64{created}, true); err != nil {
			return created, false, err
		}
	}
	if u.Archived {
		archived := true
		if err := l.EditPhotos(ctx, []int64{created}, Edit{Archived: &archived}); err != nil {
			return created, false, err
		}
	}
	return created, false, nil
}

// createFile creates the file in Uncategorized (must hold writeMu).
func (l *Library) createFile(ctx context.Context, nf ente.NewFile, key []byte) (int64, error) {
	uncategorized, err := l.ensure(ctx, ente.TypeUncategorized, uncategorizedName)
	if err != nil {
		return 0, err
	}
	nf.CollectionID = uncategorized.ID
	if nf.EncryptedKey, nf.KeyDecryptionNonce, err = entecrypto.SecretBoxSealBase64(key, uncategorized.Key); err != nil {
		return 0, err
	}
	f, err := l.museum.CreateFile(ctx, l.secrets, nf)
	if err != nil {
		return 0, err
	}
	if f.ID == 0 {
		return 0, errors.New("ente created no file")
	}
	return f.ID, l.refresh(ctx)
}

// ownHash finds a photo of the person's with this content hash, among those
// the bridge shows: a hidden photo is never revealed, not even by its id (the
// upload then makes a new copy, as Ente's own apps do across hidden).
func (l *Library) ownHash(h string) int64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for id, e := range l.files {
		if _, shown := l.visible(e); !shown {
			continue
		}
		if e.photo.OwnerID == l.secrets.UserID && e.photo.Hash == h {
			return id
		}
	}
	return 0
}

// putBlob encrypts small data (the thumbnail) as one chunk and uploads it.
func (l *Library) putBlob(ctx context.Context, data, key []byte) (ente.FileAttributes, error) {
	enc, header, err := entecrypto.EncryptChaCha20poly1305(data, key)
	if err != nil {
		return ente.FileAttributes{}, err
	}
	sum := md5.Sum(enc)
	obj, err := l.put(ctx, int64(len(enc)), b64(sum[:]), func() io.Reader { return bytes.NewReader(enc) })
	if err != nil {
		return ente.FileAttributes{}, err
	}
	return ente.FileAttributes{ObjectKey: obj, DecryptionHeader: b64(header), Size: int64(len(enc))}, nil
}

func (l *Library) putSpooled(ctx context.Context, sp *Spooled) (ente.FileAttributes, error) {
	if _, err := sp.f.Seek(0, io.SeekStart); err != nil {
		return ente.FileAttributes{}, err
	}
	obj, err := l.put(ctx, sp.cipherSize, sp.md5, func() io.Reader { return io.LimitReader(sp.f, sp.cipherSize) })
	if err != nil {
		return ente.FileAttributes{}, err
	}
	return ente.FileAttributes{ObjectKey: obj, DecryptionHeader: b64(sp.header), Size: sp.cipherSize}, nil
}

// put gets an upload address signed for size and md5, and uploads there.
func (l *Library) put(ctx context.Context, size int64, md5 string, body func() io.Reader) (string, error) {
	u, err := l.museum.UploadURL(ctx, l.secrets, size, md5)
	if err != nil {
		return "", err
	}
	if err := l.museum.Put(ctx, u.URL, body(), size, md5); err != nil {
		return "", err
	}
	return u.ObjectKey, nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
