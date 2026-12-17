package main

import (
	"bytes"
	"image"
	"image/draw"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The committed files are what this program makes (D167). PNGs, and the .ico's PNG image, are
// compared by their pixels, since a Go release may compress differently; the .ico's bitmaps,
// the SVGs (line endings aside) and the resource objects made from the committed .ico, by bytes.
// Run on amd64 and arm64 alike, so it also shows the drawing doesn't depend on the architecture.
func TestCommittedFilesAreGenerated(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(path string) []byte {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			t.Fatalf("%v (go run ./scripts/icon writes it)", err)
		}
		return b
	}
	committedICO := read("scripts/icon/pulsemap.ico")
	for path, want := range outputs() {
		got := read(path)
		switch {
		case strings.HasSuffix(path, ".png"):
			if !samePixels(t, got, want) {
				t.Errorf("%s: pixels differ from what go run ./scripts/icon makes", path)
			}
		case strings.HasSuffix(path, ".svg"):
			if strings.ReplaceAll(string(got), "\r\n", "\n") != string(want) {
				t.Errorf("%s differs from what go run ./scripts/icon makes", path)
			}
		case strings.HasSuffix(path, ".ico"):
			g, gs := icoImages(got)
			w, ws := icoImages(want)
			if len(g) != len(w) {
				t.Fatalf("%s: %d images, want %d", path, len(g), len(w))
			}
			for i := range w {
				same := gs[i] == ws[i] && bytes.Equal(g[i], w[i])
				if ws[i] >= 256 {
					same = gs[i] == ws[i] && samePixels(t, g[i], w[i])
				}
				if !same {
					t.Errorf("%s: the %d px image differs", path, ws[i])
				}
			}
		case strings.HasSuffix(path, "amd64.syso"):
			if !bytes.Equal(got, resourceObject(machineAMD64, committedICO)) {
				t.Errorf("%s isn't the committed .ico's resource object", path)
			}
		case strings.HasSuffix(path, "arm64.syso"):
			if !bytes.Equal(got, resourceObject(machineARM64, committedICO)) {
				t.Errorf("%s isn't the committed .ico's resource object", path)
			}
		default:
			t.Errorf("%s: no comparison for it", path)
		}
	}
}

func samePixels(t *testing.T, a, b []byte) bool {
	t.Helper()
	ia, err1 := png.Decode(bytes.NewReader(a))
	ib, err2 := png.Decode(bytes.NewReader(b))
	if err1 != nil || err2 != nil {
		t.Fatalf("decode: %v, %v", err1, err2)
	}
	na, nb := image.NewNRGBA(ia.Bounds()), image.NewNRGBA(ib.Bounds())
	draw.Draw(na, na.Bounds(), ia, ia.Bounds().Min, draw.Src)
	draw.Draw(nb, nb.Bounds(), ib, ib.Bounds().Min, draw.Src)
	return na.Bounds() == nb.Bounds() && bytes.Equal(na.Pix, nb.Pix)
}

// The bitmaps are laid out as Windows reads them: header, BGRA rows from the bottom up, the mask.
func TestBitmapLayout(t *testing.T) {
	img := render(mark(16), 16)
	b := dib(img)
	if len(b) != 40+16*16*4+4*16 {
		t.Fatalf("bitmap is %d bytes", len(b))
	}
	top := img.NRGBAAt(8, 0) // the image's top row is written last
	last := b[40+15*16*4+8*4:]
	if last[0] != top.B || last[1] != top.G || last[2] != top.R || last[3] != top.A {
		t.Errorf("row order: got %v, want %v", last[:4], top)
	}
}
