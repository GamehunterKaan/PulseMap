package main

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The committed files are what this program makes (D167). Images are compared by their pixels,
// within a tolerance: a Go release may compress PNGs differently, and arm64 rounds differently.
// The SVGs (line endings aside) and the resource objects made from the committed .ico, by bytes.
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
				var same bool
				switch {
				case gs[i] != ws[i]:
				case ws[i] >= 256:
					same = samePixels(t, g[i], w[i])
				default:
					same = bytes.Equal(g[i][:40], w[i][:40]) && len(g[i]) == len(w[i]) &&
						closeImages(t, undib(g[i], ws[i]), undib(w[i], ws[i]))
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
	return closeImages(t, ia, ib)
}

// The rasterizer's float32 sums round differently where the compiler fuses multiply-adds (arm64,
// GOAMD64=v3): edge pixels move by up to 2 of 255. A real change to the drawing moves far more.
const tolerance = 4

// closeImages compares premultiplied colours, as straight alpha magnifies a one-step change in
// a nearly transparent edge pixel.
func closeImages(t *testing.T, a, b image.Image) bool {
	t.Helper()
	if a.Bounds().Size() != b.Bounds().Size() {
		return false
	}
	pa, pb := image.NewRGBA(a.Bounds()), image.NewRGBA(b.Bounds())
	draw.Draw(pa, pa.Bounds(), a, a.Bounds().Min, draw.Src)
	draw.Draw(pb, pb.Bounds(), b, b.Bounds().Min, draw.Src)
	worst := 0
	for i := range pa.Pix {
		worst = max(worst, abs(int(pa.Pix[i])-int(pb.Pix[i])))
	}
	if worst > 0 {
		t.Logf("%v: a colour differs by %d (tolerance %d)", a.Bounds().Size(), worst, tolerance)
	}
	return worst <= tolerance
}

// undib reads back a bitmap's colours (TestBitmapLayout checks dib's layout).
func undib(b []byte, size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		row := b[40+(size-1-y)*size*4:]
		for x := 0; x < size; x++ {
			p := row[x*4:]
			img.SetNRGBA(x, y, color.NRGBA{R: p[2], G: p[1], B: p[0], A: p[3]})
		}
	}
	return img
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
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
