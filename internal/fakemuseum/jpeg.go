package fakemuseum

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
)

// JPEG makes a w×h JPEG; with exif, it carries DateTimeOriginal
// "2023:07:14 18:30:00" at +02:00 and a GPS position of 35.5 N, 139.25 E.
func JPEG(w, h int, exif bool) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{uint8(x), uint8(y), 128, 255})
		}
	}
	var out bytes.Buffer
	_ = jpeg.Encode(&out, img, &jpeg.Options{Quality: 80})
	b := out.Bytes()
	if !exif {
		return b
	}
	tiff := exifTIFF()
	seg := append([]byte("Exif\x00\x00"), tiff...)
	app1 := []byte{0xFF, 0xE1, 0, 0}
	binary.BigEndian.PutUint16(app1[2:], uint16(len(seg)+2))
	return append(append(append([]byte{0xFF, 0xD8}, app1...), seg...), b[2:]...)
}

// exifTIFF builds a little-endian TIFF: IFD0 → Exif IFD (date, offset) and
// GPS IFD (position).
func exifTIFF() []byte {
	le := binary.LittleEndian
	type entry struct {
		tag, typ uint16
		count    uint32
		data     []byte
	}
	rational := func(vals ...uint32) []byte {
		var b []byte
		for i := 0; i < len(vals); i += 2 {
			b = le.AppendUint32(b, vals[i])
			b = le.AppendUint32(b, vals[i+1])
		}
		return b
	}
	var buf []byte
	buf = append(buf, 'I', 'I', 42, 0, 8, 0, 0, 0)
	// layout: IFD0 at 8 (2 entries), then Exif IFD, then GPS IFD, then data.
	writeIFD := func(at int, entries []entry, dataAt int) ([]byte, int) {
		var ifd, data []byte
		ifd = le.AppendUint16(ifd, uint16(len(entries)))
		for _, e := range entries {
			ifd = le.AppendUint16(ifd, e.tag)
			ifd = le.AppendUint16(ifd, e.typ)
			ifd = le.AppendUint32(ifd, e.count)
			if len(e.data) <= 4 {
				v := append(append([]byte(nil), e.data...), make([]byte, 4-len(e.data))...)
				ifd = append(ifd, v...)
			} else {
				ifd = le.AppendUint32(ifd, uint32(dataAt+len(data)))
				data = append(data, e.data...)
			}
		}
		ifd = le.AppendUint32(ifd, 0)
		return append(ifd, data...), at + len(ifd) + len(data)
	}
	ifd0Size := 2 + 2*12 + 4
	exifAt := 8 + ifd0Size
	exifEntries := []entry{
		{0x9003, 2, 20, []byte("2023:07:14 18:30:00\x00")},
		{0x9011, 2, 7, []byte("+02:00\x00")},
	}
	exifSize := 2 + len(exifEntries)*12 + 4
	exifBytes, gpsAt := writeIFD(exifAt, exifEntries, exifAt+exifSize)
	gpsEntries := []entry{
		{1, 2, 2, []byte("N\x00")},
		{2, 5, 3, rational(35, 1, 30, 1, 0, 1)},
		{3, 2, 2, []byte("E\x00")},
		{4, 5, 3, rational(139, 1, 15, 1, 0, 1)},
	}
	gpsSize := 2 + len(gpsEntries)*12 + 4
	gpsBytes, _ := writeIFD(gpsAt, gpsEntries, gpsAt+gpsSize)
	ifd0, _ := writeIFD(8, []entry{
		{0x8769, 4, 1, le.AppendUint32(nil, uint32(exifAt))},
		{0x8825, 4, 1, le.AppendUint32(nil, uint32(gpsAt))},
	}, 8+ifd0Size)
	buf = append(buf, ifd0...)
	buf = append(buf, exifBytes...)
	return append(buf, gpsBytes...)
}
