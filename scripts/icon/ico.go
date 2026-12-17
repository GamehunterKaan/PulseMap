package main

import (
	"bytes"
	"encoding/binary"
	"image"
)

// encodeICO writes a Windows .ico: 32-bit bitmaps with their mask under 256 px, PNG at 256.
func encodeICO(imgs []image.Image) []byte {
	var data [][]byte
	for _, img := range imgs {
		if img.Bounds().Dx() >= 256 {
			data = append(data, encodePNG(img))
		} else {
			data = append(data, dib(img.(*image.NRGBA)))
		}
	}
	var b bytes.Buffer
	le := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	le([3]uint16{0, 1, uint16(len(imgs))}) // ICONDIR: reserved, type 1 (icon), count
	off := uint32(6 + 16*len(imgs))
	for i, img := range imgs {
		w := img.Bounds().Dx()
		b.Write([]byte{byte(w), byte(w), 0, 0}) // width, height (0 means 256), colours, reserved
		le([2]uint16{1, 32})                    // planes, bits per pixel
		le([2]uint32{uint32(len(data[i])), off})
		off += uint32(len(data[i]))
	}
	for _, d := range data {
		b.Write(d)
	}
	return b.Bytes()
}

// dib is an icon image's bitmap: a BITMAPINFOHEADER of twice the height, the pixels bottom-up
// as straight-alpha BGRA, then the 1-bit mask (set where fully transparent), rows padded to 32 bits.
func dib(img *image.NRGBA) []byte {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	maskRow := (w + 31) / 32 * 4
	var b bytes.Buffer
	le := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	le(uint32(40))
	le([2]int32{int32(w), int32(2 * h)})
	le([2]uint16{1, 32})
	le([6]uint32{0, uint32(w*h*4 + maskRow*h), 0, 0, 0, 0})
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			b.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	for y := h - 1; y >= 0; y-- {
		row := make([]byte, maskRow)
		for x := 0; x < w; x++ {
			if img.NRGBAAt(x, y).A == 0 {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		b.Write(row)
	}
	return b.Bytes()
}

// icoImages splits an .ico into its entries' bytes and sizes.
func icoImages(ico []byte) (imgs [][]byte, sizes []int) {
	n := int(binary.LittleEndian.Uint16(ico[4:]))
	for i := 0; i < n; i++ {
		e := ico[6+16*i:]
		w := int(e[0])
		if w == 0 {
			w = 256
		}
		size, off := binary.LittleEndian.Uint32(e[8:]), binary.LittleEndian.Uint32(e[12:])
		imgs = append(imgs, ico[off:off+size])
		sizes = append(sizes, w)
	}
	return imgs, sizes
}
