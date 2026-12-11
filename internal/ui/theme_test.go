package ui

import (
	"image"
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
