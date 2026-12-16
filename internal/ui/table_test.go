package ui

import (
	"math"
	"testing"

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
