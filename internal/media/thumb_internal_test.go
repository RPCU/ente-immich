package media

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"testing"
)

// A small file can still decode into hundreds of MB: the budget is the
// decoded size, estimated from the header.
func TestDecodeCost(t *testing.T) {
	for _, c := range []struct {
		cfg         image.Config
		format      string
		progressive bool
		ok          bool
	}{
		{image.Config{ColorModel: color.YCbCrModel, Width: 6000, Height: 4000}, "jpeg", false, true},   // 24 MP phone photo
		{image.Config{ColorModel: color.YCbCrModel, Width: 8000, Height: 6000}, "jpeg", false, true},   // 48 MP
		{image.Config{ColorModel: color.YCbCrModel, Width: 6000, Height: 4000}, "jpeg", true, false},   // progressive 24 MP
		{image.Config{ColorModel: color.YCbCrModel, Width: 3000, Height: 3000}, "jpeg", true, true},    // progressive 9 MP
		{image.Config{ColorModel: color.NRGBA64Model, Width: 7000, Height: 7000}, "png", false, false}, // 16-bit bomb
		{image.Config{ColorModel: color.NRGBAModel, Width: 7000, Height: 7000}, "png", false, true},
	} {
		if ok := decodeCost(c.cfg, c.format, c.progressive) <= maxDecodeMemory; ok != c.ok {
			t.Errorf("%dx%d %s progressive=%v: ok=%v", c.cfg.Width, c.cfg.Height, c.format, c.progressive, ok)
		}
	}
}

func TestJPEGProgressive(t *testing.T) {
	var b bytes.Buffer
	_ = jpeg.Encode(&b, image.NewRGBA(image.Rect(0, 0, 8, 8)), nil) // Go writes baseline
	if jpegProgressive(b.Bytes()) {
		t.Error("baseline JPEG seen as progressive")
	}
	prog := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC2, 0x00, 0x11}
	if !jpegProgressive(prog) {
		t.Error("SOF2 not seen")
	}
	if !jpegProgressive([]byte{0xFF, 0xD8}) {
		t.Error("unknown must count as progressive")
	}
}
