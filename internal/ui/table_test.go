package ui

import (
	"image"
	"math"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/pointer"
	"gioui.org/text"
	"golang.org/x/image/math/fixed"
)

// Cells drawn from glyphs shaped one character at a time land where shaping the whole string
// puts them (D110: no kerning is lost on the table's text), at 1 and 1.5 px/dp.
func TestCellTextMatchesShaping(t *testing.T) {
	th := NewTheme(DarkPalette)
	cells := []string{"TCP", "UDP", "ICMP", "Other", "10.0.0.17:58087", "192.168.100.254:443",
		"[2001:db8:85a3::8a2e:370:7334]:65535", "fd00::1", "1234567890", "3.8 KB", "970 B", "1.2 GB"}
	for _, px := range []int{12, 18} {
		var c cellText
		c.prepare(th, px)
		for _, s := range cells {
			th.M.Shaper.LayoutString(text.Parameters{PxPerEm: fixed.I(px), MaxWidth: math.MaxInt32}, s)
			var want []text.Glyph
			for {
				g, ok := th.M.Shaper.NextGlyph()
				if !ok {
					break
				}
				want = append(want, g)
			}
			var x fixed.Int26_6
			i := 0
			for _, r := range s {
				g := c.glyph(r)
				if i >= len(want) || g.ID != want[i].ID || max(x-want[i].X, want[i].X-x) > fixed.I(1)/2 {
					t.Fatalf("%d px %q: glyph %d at %v, shaped %+v", px, s, i, x, want[min(i, len(want)-1)])
				}
				x += g.Advance
				i++
			}
			if i != len(want) {
				t.Fatalf("%d px %q: %d glyphs, shaped %d", px, s, i, len(want))
			}
		}
	}
}

// Parts of a notch add up to what a whole one scrolls, in every pane that scrolls by rows, and no
// part scrolls more than its share (#76).
func TestWheelPartsAddUp(t *testing.T) {
	size := image.Pt(1280, 1000)
	for _, c := range []struct {
		name string
		open func(t *testing.T) (h *harness, k PaneKind, at func() int)
		step int // a notch's
		x    bool
	}{
		{"Flows", func(t *testing.T) (*harness, PaneKind, func() int) {
			h, p := openFlows(t, DarkPalette, size)
			return h, PaneFlows, func() int { return p.t.top }
		}, tableWheel, false},
		{"Flows sideways", func(t *testing.T) (*harness, PaneKind, func() int) {
			h, p := openFlows(t, DarkPalette, size)
			return h, PaneFlows, func() int { return p.t.left }
		}, 48, true},
		{"Findings", func(t *testing.T) (*harness, PaneKind, func() int) {
			h, p := findingsHarness(t, DarkPalette, image.Pt(1280, 560))
			return h, PaneFindings, func() int { return p.t.top }
		}, tableWheel, false},
		{"Details", func(t *testing.T) (*harness, PaneKind, func() int) {
			h, p := openDetails(t, DarkPalette, image.Pt(1000, 300))
			return h, PaneDetails, func() int { return p.top }
		}, tableWheel, false},
		{"Lanes", func(t *testing.T) (*harness, PaneKind, func() int) {
			h, p := openLanes(t, DarkPalette, size)
			return h, PaneLanes, func() int { return p.top }
		}, lanesWheel, false},
		{"Settings", func(t *testing.T) (*harness, PaneKind, func() int) {
			h, p := openSettings(t, DarkPalette, size)
			return h, PaneSettings, func() int { return p.first }
		}, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, k, at := c.open(t)
			r := paneArea(t, h, k)
			pt := f32.Pt(float32(r.Min.X+r.Dx()/3), float32(r.Min.Y+r.Dy()*2/3))
			scroll := func(d float32) {
				e := pointer.Event{Kind: pointer.Scroll, Source: pointer.Mouse, Position: pt, Scroll: f32.Pt(0, d)}
				if c.x {
					e.Scroll = f32.Pt(d, 0)
				}
				h.r.Queue(e)
				h.frame()
				h.frame()
			}
			for i := range 12 {
				scroll(10)
				if want := (i + 1) * c.step / 12; at() != want {
					t.Fatalf("%d twelfths of a notch scrolled %d, want %d", i+1, at(), want)
				}
			}
			scroll(-120)
			if at() != 0 {
				t.Fatalf("a notch back left it at %d", at())
			}
		})
	}
}
