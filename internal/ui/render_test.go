package ui

import (
	"flag"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/gpu/headless"
	"gioui.org/io/input"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
)

var update = flag.Bool("update", false, "rewrite the reference images in testdata/render")

// harness drives a View frame by frame with synthetic input through Gio's router (spike S15).
type harness struct {
	t    *testing.T
	r    input.Router
	ops  op.Ops
	v    *View
	size image.Point
}

// newHarness opens capture (none if empty), indexes it fully, settles the layout and pauses with
// the playhead at frac of the span, then draws one frame.
func newHarness(t *testing.T, p Palette, capture string, size image.Point, frac float64) *harness {
	t.Helper()
	h := &harness{t: t, v: NewView(NewTheme(p)), size: size}
	h.v.scan.still = true  // the shared counts are made on the frame goroutine, at once
	h.v.dock = twoStacks() // M1's layout, which the tests and references were written for
	h.v.noDetect = true    // findings only from a test's stand-in, so pictures don't follow detect's tuning
	t.Cleanup(h.v.Close)
	if capture != "" {
		if err := h.v.Open(capture); err != nil {
			t.Fatal(err)
		}
		h.v.capture.Wait()
		h.v.graph.settle(h.v.capture)
		span := h.v.capture.Span()
		h.v.playing, h.v.started = false, true
		h.v.playhead = span.Start + time.Duration(frac*float64(span.End-span.Start))
	}
	h.frame()
	return h
}

func (h *harness) frame() {
	h.ops.Reset()
	gtx := layout.Context{
		Ops:         &h.ops,
		Constraints: layout.Exact(h.size),
		Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
		Now:         time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Source:      h.r.Source(),
	}
	h.v.Frame(gtx)
	h.r.Frame(&h.ops)
}

// pointer queues one primary-button pointer event at (x, y) and draws two frames: the one that
// handles it and the redraw the window would do after it.
func (h *harness) pointer(k pointer.Kind, x, y float32) {
	h.r.Queue(pointer.Event{Kind: k, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(x, y)})
	h.frame()
	h.frame()
}

// drag presses at from, moves to to in steps and, if release, lets go there.
func (h *harness) drag(from, to f32.Point, release bool) {
	h.pointer(pointer.Press, from.X, from.Y)
	for i := 1; i <= 8; i++ {
		p := from.Add(to.Sub(from).Mul(float32(i) / 8))
		h.pointer(pointer.Move, p.X, p.Y)
	}
	if release {
		h.pointer(pointer.Release, to.X, to.Y)
	}
}

// TestMain pins the clock zone (D121(1)) so the render references show the same clock times on
// every machine, whatever its own zone.
func TestMain(m *testing.M) {
	clockZone = time.UTC
	os.Exit(m.Run())
}

// screenshot renders the last frame headless.
func (h *harness) screenshot() *image.RGBA {
	h.t.Helper()
	win, err := headless.NewWindow(h.size.X, h.size.Y)
	if err != nil {
		h.t.Skipf("no headless renderer here (SPEC Q-2): %v", err)
	}
	defer win.Release()
	if err := win.Frame(&h.ops); err != nil {
		h.t.Fatal(err)
	}
	img := image.NewRGBA(image.Rectangle{Max: h.size})
	if err := win.Screenshot(img); err != nil {
		h.t.Fatal(err)
	}
	return img
}

// renderAllowance is how many bad pixels a picture may have (D241): CI's renderers and this
// machine's three adapters drew every reference within 3, so a moved label (hundreds) fails.
const renderAllowance = 100

// checkRender compares img against testdata/render/name-<palette>.png (D20). Rerun with -update
// after an intended visual change, and look at the new image before committing.
func checkRender(t *testing.T, name string, p Palette, img *image.RGBA) {
	t.Helper()
	ref := filepath.Join("testdata", "render", name+"-"+p.Name+".png")
	if *update {
		writePNG(t, ref, img)
		return
	}
	want := readPNG(t, ref)
	diff, bad := compare(img, want)
	t.Logf("render %s-%s: %d bad pixels", name, p.Name, bad)
	if bad > renderAllowance {
		out := filepath.Join(os.TempDir(), "pulsemap-"+name+"-"+p.Name+".png")
		writePNG(t, out, img)
		t.Fatalf("%d pixels differ (max channel diff %d); got %s", bad, diff, out)
	}
}

// checkGraphRender is checkRender for a picture with the Graph laid out on a capture: drawn on
// every architecture, compared on amd64 only. The force layout runs thousands of float steps, and
// arm64's compiler fuses other multiply-adds than amd64's, so a capture lays out elsewhere there
// and the Graph's property tests stand in for its pixels (D231, #34). A picture without the Graph
// must not take this mark to pass on arm64.
func checkGraphRender(t *testing.T, name string, p Palette, img *image.RGBA) {
	t.Helper()
	if runtime.GOARCH != "amd64" {
		t.Logf("render %s-%s: the Graph lays out differently on %s, not compared (D231)", name, p.Name, runtime.GOARCH)
		return
	}
	checkRender(t, name, p, img)
}

var palettes = []Palette{DarkPalette, LightPalette}

// TestRenderGraphAndTimeline: the default layout with a capture.
func TestRenderGraphAndTimeline(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			checkGraphRender(t, "graph_timeline", p, h.screenshot())
		})
	}
}

// TestRenderDockDrag: the Graph tab dragged over the Timeline stack's right zone.
func TestRenderDockDrag(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
			bottom := h.v.dockUI.stacks[1].r
			h.drag(tabCentre(t, h, PaneGraph), f32.Pt(float32(bottom.Max.X-40), float32(dockTop+bottom.Min.Y+bottom.Dy()/2)), false)
			if !h.v.dockUI.drag.dragging {
				t.Fatal("not dragging")
			}
			checkGraphRender(t, "dock_drag", p, h.screenshot())
		})
	}
}

// TestRenderTabClickAndEmpty: a pane shown by a click on its tab, and the hint
// when every pane is closed.
func TestRenderTabClickAndEmpty(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
			for _, k := range paneKinds {
				if h.v.panes[k] == nil {
					t.Fatalf("%s isn't registered", k.Title())
				}
			}
			matrix := tabCentre(t, h, PaneMatrix)
			h.pointer(pointer.Press, matrix.X, matrix.Y)
			h.pointer(pointer.Release, matrix.X, matrix.Y)
			if got := h.v.dock.Root.visible(); got[0] != PaneMatrix {
				t.Fatalf("visible %v", got)
			}
			checkRender(t, "dock_tab_click", p, h.screenshot())
			for _, k := range paneKinds {
				h.v.dock.Close(k)
			}
			h.frame()
			checkRender(t, "dock_empty", p, h.screenshot())
		})
	}
}

// The dock sits below the bar; tests run at 1 px per dp.
const dockTop = barDp

// tabCentre is the centre of k's tab in the last frame, in window coordinates.
func tabCentre(t *testing.T, h *harness, k PaneKind) f32.Point {
	t.Helper()
	for _, tr := range h.v.dockUI.tabs {
		if tr.kind == k {
			c := tr.r.Min.Add(tr.r.Max).Div(2)
			return f32.Pt(float32(c.X), float32(c.Y+dockTop))
		}
	}
	t.Fatalf("%s has no tab", k)
	return f32.Point{}
}

// TestDockDragMovesPane drives a full drag through the window: Graph onto the right of the
// Timeline stack, then a splitter drag, then Escape cancelling a drag.
func TestDockDragMovesPane(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(800, 500), 0.5)
	bottom := h.v.dockUI.stacks[1].r
	h.drag(tabCentre(t, h, PaneGraph), f32.Pt(float32(bottom.Max.X-40), float32(dockTop+bottom.Min.Y+bottom.Dy()/2)), true)
	want := "rows([matrix* lanes] / columns([timeline* flows details] | [graph*]))"
	if got := str(h.v.dock.Root); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	h.frame()

	// The rows splitter sits at 72% of the dock's height; drag it up to 40%.
	dockH := float32(500 - dockTop)
	h.drag(f32.Pt(400, dockTop+0.72*dockH), f32.Pt(400, dockTop+0.4*dockH), true)
	if f := h.v.dock.Root.Frac; f < 0.39 || f > 0.41 {
		t.Fatalf("splitter at %.3f, want 0.40", f)
	}

	// Escape during a drag cancels it.
	h.frame()
	before := str(h.v.dock.Root)
	h.drag(tabCentre(t, h, PaneGraph), f32.Pt(700, 400), false)
	h.r.Queue(key.Event{Name: key.NameEscape, State: key.Press})
	h.frame()
	h.pointer(pointer.Release, 700, 400)
	if got := str(h.v.dock.Root); got != before {
		t.Fatalf("Escape didn't cancel: %s", got)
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

// TestRenderDefaultLayout: D121's default layout with a capture, at the window's default size.
func TestRenderDefaultLayout(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			utcClock(t) // Details shows clock times
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
			h.v.dock = newDock()
			h.frame()
			checkGraphRender(t, "default_layout", p, h.screenshot())
		})
	}
}

// TestStatusKeepsCounts: when the bar's status doesn't fit, the file name gives way, not the
// counts (#48). On net-small at narrow windows, and on PULSEMAP_CHECK_CAPTURE (Neris at 1280 px
// once ended "4241 endpoints · 4…").
func TestStatusKeepsCounts(t *testing.T) {
	cases := []struct {
		capture string
		widths  []int
	}{{"../../testdata/net-small.pcapng", []int{1280, 1100, 1000}}}
	if c := os.Getenv("PULSEMAP_CHECK_CAPTURE"); c != "" {
		cases = append(cases, struct {
			capture string
			widths  []int
		}{c, []int{1280}})
	}
	for _, c := range cases {
		for _, w := range c.widths {
			h := newHarness(t, DarkPalette, c.capture, image.Pt(w, 800), 0.5)
			want := fmt.Sprintf(" %d conv", len(h.v.capture.Conversations()))
			s := h.v.bar.shown
			if !strings.Contains(s, want) {
				t.Errorf("%s at %d px: the status reads %q, want it to hold %q", filepath.Base(c.capture), w, s, want)
			}
			if sw := labelWidth(h.gtx(), h.v.th, 13, s); sw > h.v.bar.room {
				t.Errorf("%s at %d px: %q is %d px wide in %d: cut at its end", filepath.Base(c.capture), w, s, sw, h.v.bar.room)
			}
		}
	}
}
