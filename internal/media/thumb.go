package media

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif" // decoders for image.Decode
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"

	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

const (
	// ThumbSize is the longest side of a thumbnail, like Ente's
	// (upload/thumbnail.ts maxThumbnailDimension).
	ThumbSize = 720
	// thumbQuality is Ente's starting JPEG quality (0.7).
	thumbQuality = 70
	// maxDecodeBytes bounds the file decoded for a thumbnail, maxDecodeMemory
	// what decoding it may take (estimated from its header, see decodeCost):
	// larger images get the placeholder instead of the memory.
	maxDecodeBytes  = 64 << 20
	maxDecodeMemory = 200 << 20
)

// decoding makes images decode one at a time: with maxDecodeMemory, the pod
// never holds more than ~200 MB for thumbnails, beside Ente's Argon2 at login.
var decoding = make(chan struct{}, 1)

// decodeCost estimates the bytes Go's decoders allocate for an image, from
// its header: 16-bit PNGs take 8 bytes a pixel, progressive JPEGs keep every
// DCT coefficient as int32 (up to 12 bytes a pixel) beside the image.
func decodeCost(cfg image.Config, format string, progressive bool) int64 {
	px := int64(cfg.Width) * int64(cfg.Height)
	perPixel := int64(4)
	switch cfg.ColorModel {
	case color.RGBA64Model, color.NRGBA64Model, color.Gray16Model, color.Alpha16Model:
		perPixel = 8
	}
	if format == "jpeg" && progressive {
		perPixel = 16
	}
	return px * perPixel
}

// jpegProgressive says a JPEG's header (the bytes image.DecodeConfig read)
// has a progressive frame marker (SOF2, or SOF6/SOF10/SOF14) before its data.
func jpegProgressive(hdr []byte) bool {
	for i := 2; i+4 <= len(hdr); {
		if hdr[i] != 0xFF {
			return false
		}
		m := hdr[i+1]
		switch m {
		case 0xC2, 0xC6, 0xCA, 0xCE:
			return true
		case 0xC0, 0xC1, 0xC3, 0xC5, 0xC7, 0xC9, 0xCB, 0xCD, 0xCF, 0xDA:
			return false
		case 0xFF:
			i++
			continue
		}
		i += 2 + int(hdr[i+2])<<8 + int(hdr[i+3])
	}
	// Unknown: assume the costly kind.
	return true
}

// videoExts are the extensions uploaded as videos (Ente's fileType 1).
var videoExts = map[string]bool{
	".mp4": true, ".m4v": true, ".mov": true, ".qt": true, ".webm": true, ".mkv": true, ".avi": true,
	".3gp": true, ".3g2": true, ".mts": true, ".m2ts": true, ".wmv": true, ".mpg": true, ".mpeg": true, ".ogv": true,
}

// IsVideo says the upload is a video, from its name, else its first bytes.
func IsVideo(name string, head []byte) bool {
	if videoExts[strings.ToLower(path.Ext(name))] {
		return true
	}
	return strings.HasPrefix(http.DetectContentType(head), "video/")
}

// decodable says Go can make a thumbnail of this content.
func decodable(head []byte) bool {
	switch http.DetectContentType(head) {
	case "image/jpeg", "image/png", "image/gif", "image/webp":
		return true
	}
	return false
}

// Thumb is an upload's thumbnail.
type Thumb struct {
	JPEG []byte
	// Width and Height are the original's (0 when unknown).
	Width, Height int
	// Placeholder says it is the neutral placeholder (Ente's
	// hasStaticThumbnail).
	Placeholder bool
}

// Thumbnail makes the thumbnail of content (size bytes, head its first
// bytes): a JPEG of at most ThumbSize pixels, or the placeholder. open gives
// the content from the start; it is called at most twice.
func Thumbnail(head []byte, size int64, open func() (io.Reader, error)) Thumb {
	if !decodable(head) || size > maxDecodeBytes {
		return placeholderThumb()
	}
	r, err := open()
	if err != nil {
		return placeholderThumb()
	}
	var hdr bytes.Buffer
	cfg, format, err := image.DecodeConfig(io.TeeReader(io.LimitReader(r, maxDecodeBytes), &hdr))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 ||
		decodeCost(cfg, format, format == "jpeg" && jpegProgressive(hdr.Bytes())) > maxDecodeMemory {
		return placeholderThumb()
	}
	if r, err = open(); err != nil {
		return placeholderThumb()
	}
	decoding <- struct{}{}
	defer func() { <-decoding }()
	img, _, err := image.Decode(io.LimitReader(r, maxDecodeBytes))
	if err != nil {
		return placeholderThumb()
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if tw, th := fit(w, h); tw != w || th != h {
		dst := image.NewRGBA(image.Rect(0, 0, tw, th))
		xdraw.CatmullRom.Scale(dst, dst.Bounds(), img, b, xdraw.Src, nil)
		img = dst
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, flatten(img), &jpeg.Options{Quality: thumbQuality}); err != nil {
		return placeholderThumb()
	}
	return Thumb{JPEG: out.Bytes(), Width: cfg.Width, Height: cfg.Height}
}

// fit scales w×h to at most ThumbSize on the longest side.
func fit(w, h int) (int, int) {
	if w <= ThumbSize && h <= ThumbSize {
		return w, h
	}
	if w >= h {
		return ThumbSize, max(1, h*ThumbSize/w)
	}
	return max(1, w*ThumbSize/h), ThumbSize
}

// flatten puts transparent images on white (JPEG has no alpha).
func flatten(img image.Image) image.Image {
	if o, ok := img.(interface{ Opaque() bool }); ok && o.Opaque() {
		return img
	}
	dst := image.NewRGBA(img.Bounds())
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(dst, dst.Bounds(), img, img.Bounds().Min, draw.Over)
	return dst
}

var placeholder = sync.OnceValue(func() []byte {
	img := image.NewGray(image.Rect(0, 0, 256, 256))
	draw.Draw(img, img.Bounds(), image.NewUniform(color.Gray{Y: 0x80}), image.Point{}, draw.Src)
	var out bytes.Buffer
	_ = jpeg.Encode(&out, img, &jpeg.Options{Quality: 60})
	return out.Bytes()
})

func placeholderThumb() Thumb { return Thumb{JPEG: placeholder(), Placeholder: true} }

// Placeholder is the neutral thumbnail of what Go can't decode (videos,
// HEIC…).
func Placeholder() Thumb { return placeholderThumb() }
