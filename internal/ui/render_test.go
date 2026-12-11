package ui

import (
	"flag"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gioui.org/gpu/headless"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
)

var update = flag.Bool("update", false, "rewrite the reference images in testdata/render")

// render draws the whole window for a capture with the playhead at frac of the span.
func render(t *testing.T, p Palette, capture string, size image.Point, frac float64) *image.RGBA {
	t.Helper()
	win, err := headless.NewWindow(size.X, size.Y)
	if err != nil {
		t.Skipf("no headless renderer here (SPEC Q-2): %v", err)
	}
	defer win.Release()
	v := NewView(NewTheme(p))
	if err := v.Open(capture); err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	v.capture.Wait()
	v.graph.settle(v.capture, 600)
	span := v.capture.Span()
	v.playing, v.started = false, true
	v.playhead = span.Start + time.Duration(frac*float64(span.End-span.Start))

	var ops op.Ops
	gtx := layout.Context{
		Ops:         &ops,
		Constraints: layout.Exact(size),
		Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
		Now:         time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	v.Frame(gtx)
	if err := win.Frame(&ops); err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rectangle{Max: size})
	if err := win.Screenshot(img); err != nil {
		t.Fatal(err)
	}
	return img
}

// TestRenderGraphAndTimeline compares the M0 window against a reference image (D20).
// Rerun with -update after an intended visual change, and look at the new image before committing.
func TestRenderGraphAndTimeline(t *testing.T) {
	for _, p := range []Palette{DarkPalette, LightPalette} {
		t.Run(p.Name, func(t *testing.T) { checkRender(t, p) })
	}
}

func checkRender(t *testing.T, p Palette) {
	img := render(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	ref := filepath.Join("testdata", "render", "graph_timeline-"+p.Name+".png")
	if *update {
		writePNG(t, ref, img)
		return
	}
	want := readPNG(t, ref)
	if diff, bad := compare(img, want); bad > len(img.Pix)/4/200 {
		out := filepath.Join(t.TempDir(), "got.png")
		writePNG(t, out, img)
		t.Fatalf("%d pixels differ (max channel diff %d); got %s", bad, diff, out)
	}
}

// compare counts pixels whose channels differ by more than a small tolerance, so GPU
// rounding doesn't fail the test but a moved or missing shape does.
func compare(a, b *image.RGBA) (maxDiff, bad int) {
	if a.Bounds() != b.Bounds() {
		return 255, len(a.Pix) / 4
	}
	for i := 0; i < len(a.Pix); i += 4 {
		worst := 0
		for c := 0; c < 3; c++ {
			d := int(a.Pix[i+c]) - int(b.Pix[i+c])
			worst = max(worst, d, -d)
		}
		maxDiff = max(maxDiff, worst)
		if worst > 24 {
			bad++
		}
	}
	return maxDiff, bad
}

func writePNG(t *testing.T, path string, img image.Image) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
}

func readPNG(t *testing.T, path string) *image.RGBA {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	defer f.Close()
	m, err := png.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	rgba := image.NewRGBA(m.Bounds())
	for y := m.Bounds().Min.Y; y < m.Bounds().Max.Y; y++ {
		for x := m.Bounds().Min.X; x < m.Bounds().Max.X; x++ {
			rgba.Set(x, y, m.At(x, y))
		}
	}
	return rgba
}
