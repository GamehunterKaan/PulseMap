package ui

import (
	"fmt"
	"image"
	"image/color"
	"testing"
)

// The palette follows Windows unless the setting fixes it (D73).
func TestThemeFollowsSetting(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, DarkPalette, "", image.Pt(400, 300), 0)
	h.v.UseConfigDir(dir)
	if h.v.th.Name != DarkPalette.Name {
		t.Fatal("not following yet: keeps the palette it was given")
	}
	h.v.system.Store(1) // Windows switched to light
	h.frame()
	if h.v.th.Name != LightPalette.Name {
		t.Fatal("didn't follow Windows to light")
	}
	h.run("Theme: dark")
	if h.v.th.Name != DarkPalette.Name || loadSettings(dir).Theme != "dark" {
		t.Fatalf("Theme: dark gave %s, saved %q", h.v.th.Name, loadSettings(dir).Theme)
	}
	h.v.system.Store(2)
	h.v.system.Store(1)
	h.frame()
	if h.v.th.Name != DarkPalette.Name {
		t.Fatal("a fixed theme followed Windows")
	}
	h.run("Theme: follow Windows")
	if h.v.th.Name != LightPalette.Name {
		t.Fatal("follow didn't go back to Windows' light")
	}
	if h.v.th.M.Shaper == nil {
		t.Fatal("lost the shaper")
	}
}

// TestWarmTextContrast: text in the warm accent (labels of selected and connected items, warnings)
// reads at 4.5:1 or better on the background, the surface and the selection's row tints, in
// both themes (#48). Light's Playhead itself is 3.6:1 on its background.
func TestWarmTextContrast(t *testing.T) {
	for _, p := range palettes {
		on := map[string]color.NRGBA{"background": p.Background, "surface": p.Surface}
		for _, a := range []float32{0x1c, 0x30, 0x48} { // the tints of carrying and selected rows
			on[fmt.Sprintf("a %#x tint", int(a))] = lerpColor(p.Background, p.Playhead, a/255)
		}
		for name, bg := range on {
			if c := contrast(p.WarmText, bg); c < 4.5 {
				t.Errorf("%s: warm text %.2f:1 on the %s", p.Name, c, name)
			}
		}
	}
}
