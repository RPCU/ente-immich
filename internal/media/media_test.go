package media_test

import (
	"bytes"
	"image/jpeg"
	"io"
	"math"
	"testing"
	"time"

	"github.com/RPCU/ente-immich/internal/fakemuseum"
	"github.com/RPCU/ente-immich/internal/media"
)

func TestReadEXIF(t *testing.T) {
	x, err := media.ReadEXIF(fakemuseum.JPEG(64, 48, true))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2023, 7, 14, 16, 30, 0, 0, time.UTC)
	if !x.Taken.Equal(want) || !x.HasOffset || x.Local != "2023-07-14T18:30:00" || x.Offset != "+02:00" {
		t.Errorf("date: %v %q %q", x.Taken, x.Local, x.Offset)
	}
	if x.Lat == nil || math.Abs(*x.Lat-35.5) > 1e-9 || math.Abs(*x.Lng-139.25) > 1e-9 {
		t.Errorf("position: %v", x)
	}
	if _, err := media.ReadEXIF(fakemuseum.JPEG(8, 8, false)); err == nil {
		t.Error("EXIF found in a JPEG without")
	}
	for _, junk := range [][]byte{nil, []byte("GIF89a"), {0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF}, {0xFF, 0xD8, 0xFF, 0xE1, 0, 10, 'E', 'x', 'i', 'f', 0, 0, 'I', 'I'}} {
		if _, err := media.ReadEXIF(junk); err == nil {
			t.Errorf("EXIF in %q", junk)
		}
	}
}

func TestThumbnail(t *testing.T) {
	src := fakemuseum.JPEG(1600, 900, true)
	open := func() (io.Reader, error) { return bytes.NewReader(src), nil }
	th := media.Thumbnail(src[:min(len(src), media.HeadSize)], int64(len(src)), open)
	if th.Placeholder || th.Width != 1600 || th.Height != 900 {
		t.Fatalf("%+v", th)
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(th.JPEG))
	if err != nil || cfg.Width != media.ThumbSize || cfg.Height != 405 {
		t.Errorf("thumbnail %dx%d %v", cfg.Width, cfg.Height, err)
	}
	// Small images keep their size.
	small := fakemuseum.JPEG(100, 50, false)
	th = media.Thumbnail(small, int64(len(small)), func() (io.Reader, error) { return bytes.NewReader(small), nil })
	if cfg, _ := jpeg.DecodeConfig(bytes.NewReader(th.JPEG)); cfg.Width != 100 || th.Placeholder {
		t.Errorf("small: %+v", cfg)
	}
	// What Go can't decode gets the placeholder, never an error.
	heic := append([]byte("\x00\x00\x00\x18ftypheic"), make([]byte, 100)...)
	for _, head := range [][]byte{heic, []byte("not an image"), src[:100]} {
		th := media.Thumbnail(head, int64(len(head)), func() (io.Reader, error) { return bytes.NewReader(head), nil })
		if !th.Placeholder || len(th.JPEG) == 0 {
			t.Errorf("%q: %+v", head[:8], th.Placeholder)
		}
	}
}

func TestIsVideo(t *testing.T) {
	for name, want := range map[string]bool{"a.MP4": true, "b.mov": true, "c.jpg": false, "d.heic": false, "e": false} {
		if media.IsVideo(name, []byte("x")) != want {
			t.Errorf("%s", name)
		}
	}
}
