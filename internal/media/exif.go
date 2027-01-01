// Package media reads what an upload needs from a photo or video without
// external tools: its kind, the EXIF date and place of JPEGs, and a JPEG
// thumbnail for the image formats Go decodes (JPEG, PNG, GIF, WebP). Other
// formats (HEIC, AVIF, RAW, videos) get a neutral placeholder thumbnail:
// Ente's apps show theirs once they regenerate it, and the original is
// untouched.
package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// HeadSize is how much of the start of a file EXIF is looked for in (JPEG
// keeps it in the first APP1 segment, at most 64 KiB).
const HeadSize = 256 << 10

// EXIF is what an upload keeps from a photo's EXIF.
type EXIF struct {
	// Taken is DateTimeOriginal: an absolute time when the offset is known
	// (HasOffset), else the wall-clock time read as UTC.
	Taken     time.Time
	HasOffset bool
	// Local is the wall-clock time ("2006-01-02T15:04:05"), Offset "+02:00"
	// when known.
	Local, Offset string
	Lat, Lng      *float64
}

var errNoEXIF = errors.New("no EXIF")

// ReadEXIF finds the EXIF of a JPEG in its first bytes. Anything it can't
// read is simply missing.
func ReadEXIF(head []byte) (EXIF, error) {
	tiff, err := jpegAPP1(head)
	if err != nil {
		return EXIF{}, err
	}
	return parseTIFF(tiff)
}

// jpegAPP1 returns the TIFF data of a JPEG's Exif APP1 segment.
func jpegAPP1(b []byte) ([]byte, error) {
	if len(b) < 4 || b[0] != 0xFF || b[1] != 0xD8 {
		return nil, errNoEXIF
	}
	i := 2
	for i+4 <= len(b) {
		if b[i] != 0xFF {
			return nil, errNoEXIF
		}
		marker := b[i+1]
		if marker == 0xD8 || (marker >= 0xD0 && marker <= 0xD7) || marker == 0x01 || marker == 0xFF {
			i++
			continue
		}
		if marker == 0xDA || marker == 0xD9 { // image data: no EXIF before it
			return nil, errNoEXIF
		}
		n := int(binary.BigEndian.Uint16(b[i+2:]))
		if n < 2 || i+2+n > len(b) {
			return nil, errNoEXIF
		}
		seg := b[i+4 : i+2+n]
		if marker == 0xE1 && bytes.HasPrefix(seg, []byte("Exif\x00\x00")) {
			return seg[6:], nil
		}
		i += 2 + n
	}
	return nil, errNoEXIF
}

type tiffReader struct {
	b     []byte
	order binary.ByteOrder
}

type ifdEntry struct {
	tag, typ uint16
	count    uint32
	value    []byte // the value bytes (inline or at the offset)
}

const (
	tagExifIFD          = 0x8769
	tagGPSIFD           = 0x8825
	tagDateTimeOriginal = 0x9003
	tagOffsetOriginal   = 0x9011
	tagGPSLatRef        = 1
	tagGPSLat           = 2
	tagGPSLngRef        = 3
	tagGPSLng           = 4
	// maxEntries bounds an IFD: a real one has a few dozen.
	maxEntries = 512
)

var typeSizes = map[uint16]int{1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}

func parseTIFF(b []byte) (EXIF, error) {
	if len(b) < 8 {
		return EXIF{}, errNoEXIF
	}
	t := tiffReader{b: b}
	switch string(b[:2]) {
	case "II":
		t.order = binary.LittleEndian
	case "MM":
		t.order = binary.BigEndian
	default:
		return EXIF{}, errNoEXIF
	}
	ifd0, err := t.ifd(t.order.Uint32(b[4:]))
	if err != nil {
		return EXIF{}, err
	}
	var out EXIF
	if e, ok := ifd0[tagExifIFD]; ok {
		if exif, err := t.ifd(t.uint(e)); err == nil {
			out.readDate(t, exif)
		}
	}
	if e, ok := ifd0[tagGPSIFD]; ok {
		if gps, err := t.ifd(t.uint(e)); err == nil {
			out.Lat, out.Lng = t.gps(gps)
		}
	}
	return out, nil
}

// ifd reads the entries of the IFD at offset.
func (t tiffReader) ifd(offset uint32) (map[uint16]ifdEntry, error) {
	if int64(offset)+2 > int64(len(t.b)) {
		return nil, errNoEXIF
	}
	n := int(t.order.Uint16(t.b[offset:]))
	if n > maxEntries || int(offset)+2+12*n > len(t.b) {
		return nil, errNoEXIF
	}
	out := make(map[uint16]ifdEntry, n)
	for i := range n {
		e := t.b[int(offset)+2+12*i:]
		entry := ifdEntry{tag: t.order.Uint16(e), typ: t.order.Uint16(e[2:]), count: t.order.Uint32(e[4:])}
		size, ok := typeSizes[entry.typ]
		if !ok || entry.count > 1<<16 {
			continue
		}
		total := size * int(entry.count)
		if total <= 4 {
			entry.value = e[8 : 8+total]
		} else {
			off := int64(t.order.Uint32(e[8:]))
			if off+int64(total) > int64(len(t.b)) {
				continue
			}
			entry.value = t.b[off : off+int64(total)]
		}
		out[entry.tag] = entry
	}
	return out, nil
}

func (t tiffReader) uint(e ifdEntry) uint32 {
	switch {
	case e.typ == 4 && len(e.value) >= 4:
		return t.order.Uint32(e.value)
	case e.typ == 3 && len(e.value) >= 2:
		return uint32(t.order.Uint16(e.value))
	}
	return 0
}

func ascii(e ifdEntry) string {
	return strings.TrimRight(string(e.value), "\x00 ")
}

func (x *EXIF) readDate(t tiffReader, ifd map[uint16]ifdEntry) {
	e, ok := ifd[tagDateTimeOriginal]
	if !ok || e.typ != 2 {
		return
	}
	local, err := time.Parse("2006:01:02 15:04:05", ascii(e))
	if err != nil || local.Year() < 1800 {
		return
	}
	x.Local, x.Taken = local.Format("2006-01-02T15:04:05"), local
	if o, ok := ifd[tagOffsetOriginal]; ok && o.typ == 2 {
		if off, err := time.Parse("-07:00", ascii(o)); err == nil {
			x.Offset, x.HasOffset = ascii(o), true
			_, secs := off.Zone()
			x.Taken = local.Add(-time.Duration(secs) * time.Second)
		}
	}
}

// gps reads the position, refusing impossible values and 0,0.
func (t tiffReader) gps(ifd map[uint16]ifdEntry) (*float64, *float64) {
	lat, ok1 := t.degrees(ifd[tagGPSLat])
	lng, ok2 := t.degrees(ifd[tagGPSLng])
	if !ok1 || !ok2 {
		return nil, nil
	}
	if strings.HasPrefix(ascii(ifd[tagGPSLatRef]), "S") {
		lat = -lat
	}
	if strings.HasPrefix(ascii(ifd[tagGPSLngRef]), "W") {
		lng = -lng
	}
	if math.Abs(lat) > 90 || math.Abs(lng) > 180 || (lat == 0 && lng == 0) {
		return nil, nil
	}
	return &lat, &lng
}

// degrees reads three rationals (degrees, minutes, seconds).
func (t tiffReader) degrees(e ifdEntry) (float64, bool) {
	if e.typ != 5 || e.count != 3 || len(e.value) != 24 {
		return 0, false
	}
	var v [3]float64
	for i := range v {
		num, den := t.order.Uint32(e.value[8*i:]), t.order.Uint32(e.value[8*i+4:])
		if den == 0 {
			return 0, false
		}
		v[i] = float64(num) / float64(den)
	}
	return v[0] + v[1]/60 + v[2]/3600, true
}

// String describes what was found, without the values (for tests).
func (x EXIF) String() string {
	return fmt.Sprintf("taken=%v offset=%v located=%v", !x.Taken.IsZero(), x.HasOffset, x.Lat != nil)
}
