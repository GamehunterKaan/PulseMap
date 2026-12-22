package ui

import (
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
	if h.v.th.Name != DarkPalette.Name {
		t.Fatalf("Theme: dark gave %s", h.v.th.Name)
	}
	eventually(t, "Theme: dark wasn't saved", func() bool { return loadSettings(dir).Theme == "dark" })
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

// TestWarmTextContrast: text in the warm accent (labels of selected and connected items,
// warnings) and plain text read at 4.5:1 or better on the background, the surface and the
// selection's tints as Gio blends them, in linear light, in both themes (#48). Light's Playhead
// itself is 3.6:1 on its background, and dark's old selected-row tint left text at 4.0:1.
func TestWarmTextContrast(t *testing.T) {
	for _, p := range palettes {
		on := map[string]color.NRGBA{"background": p.Background, "surface": p.Surface,
			"tint": linearOver(p.Tint, p.Background), "strong tint": linearOver(p.TintStrong, p.Background)}
		for name, bg := range on {
			for what, fg := range map[string]color.NRGBA{"warm text": p.WarmText, "text": p.Text} {
				if c := contrast(fg, bg); c < 4.5 {
					t.Errorf("%s: %s %.2f:1 on the %s", p.Name, what, c, name)
				}
			}
		}
	}
}
