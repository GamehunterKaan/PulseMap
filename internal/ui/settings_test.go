package ui

import (
	"encoding/json"
	"image"
	"slices"
	"strings"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/key"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
)

// openSettings shows the settings pane in front, with the first two kinds' thresholds open.
func openSettings(t *testing.T, pal Palette, size image.Point) (*harness, *Settings) {
	t.Helper()
	h := newHarness(t, pal, "../../testdata/small.pcap", size, 0.5)
	h.v.dock = newDock()
	h.v.dock.Show(PaneSettings)
	p := h.v.panes[PaneSettings].(*Settings)
	h.frame() // the fields loaded
	p.kinds[0].open, p.kinds[1].open = true, true
	p.kinds[0].vals[0].ed.SetText("40") // changed: its default and Reset show
	p.kinds[2].on = false
	p.v.setFindingsConfig(p.config())
	h.frame()
	h.frame()
	return h, p
}

func TestRenderSettings(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h, _ := openSettings(t, pal, image.Pt(1280, 800))
			checkRender(t, "settings", pal, h.screenshot())
		})
	}
}

// The settings at every pane size (#39, D172): every text checked, thresholds open, and too
// small, it says so.
func TestSettingsSmallSizes(t *testing.T) {
	paneSweep(t, PaneSettings, func(h *harness, size image.Point) sweepState {
		p := h.v.panes[PaneSettings].(*Settings)
		p.kinds[0].open, p.kinds[3].open = true, true
		p.kinds[0].vals[0].ed.SetText("2") // under its least: the note shows
		p.config()
		if p.small {
			return sweepTooSmall
		}
		return sweepDrew
	})
}

// settingsRect is where the settings pane is drawn, in window coordinates.
func settingsRect(t *testing.T, h *harness) image.Rectangle {
	t.Helper()
	for _, r := range h.v.dockUI.panes {
		if r.kind == PaneSettings {
			return r.r.Add(image.Pt(0, h.v.barH))
		}
	}
	t.Fatal("no settings pane")
	return image.Rectangle{}
}

// clickSettings clicks at a point local to the settings pane.
func (h *harness) clickSettings(pt image.Point) {
	h.t.Helper()
	at := settingsRect(h.t, h).Min.Add(pt)
	h.click(f32.Pt(float32(at.X), float32(at.Y)), 0)
}

// The settings from Findings' Kinds menu to the settings file (D172, S2): a kind's box turns it
// off and on, a threshold typed is kept while it differs from the default, a number out of
// range is kept to it and says so, the window's shortcuts pause while a field has the caret,
// and Reset takes the value back out of the file.
func TestSettingsEdit(t *testing.T) {
	h, f := detected(t, "../../testdata/net-small.pcapng")
	h.clickPane(f.controlAt[1].Add(image.Pt(12, 12)))
	h.chooseEntry("Detection settings…")
	if s := h.v.dock.Root.stackOf(PaneSettings); s == nil || s.Tabs[s.Active] != PaneSettings || h.v.focus != PaneSettings {
		t.Fatalf("Detection settings… didn't bring the pane: %s, focus %s", str(h.v.dock.Root), h.v.focus)
	}
	h.frame()
	p := h.v.panes[PaneSettings].(*Settings)
	k := p.kinds[0]
	saved := func() detect.Config { return h.v.prefs.settings.Findings.Config }
	mid := func(r image.Rectangle) image.Point {
		if r.Empty() {
			t.Fatal("not drawn")
		}
		return r.Min.Add(r.Max).Div(2)
	}

	h.clickSettings(mid(k.boxAt))
	if k.on || !slices.Equal(saved().Off, []string{k.d.Name}) || !h.v.findingsDirty {
		t.Fatalf("the box: on %v, off %v, dirty %v", k.on, saved().Off, h.v.findingsDirty)
	}
	h.clickSettings(mid(k.boxAt))
	if !k.on || len(saved().Off) != 0 {
		t.Fatalf("the box again: on %v, off %v", k.on, saved().Off)
	}
	if b, _ := json.Marshal(h.v.prefs.settings); strings.Contains(string(b), `"findings"`) {
		t.Fatalf("defaults written to the file: %s", b)
	}

	// Open the thresholds, and type into the first.
	h.clickSettings(mid(k.foldAt))
	if !k.open {
		t.Fatal("Thresholds didn't open")
	}
	vs := k.vals[0]
	h.clickSettings(mid(vs.fieldAt))
	if !h.focusCtx().Focused(&vs.ed) {
		t.Fatal("the field didn't take the caret")
	}
	playing := h.v.playing
	h.press(key.NameSpace, 0)
	if h.v.playing != playing {
		t.Fatal("Space played while the field had the caret")
	}
	set := func(s string) {
		h.r.Queue(key.EditEvent{Range: key.Range{Start: 0, End: vs.ed.Len()}, Text: s})
		h.frame()
		h.frame()
	}
	set("35")
	if got := saved().Thresholds[k.d.Name][vs.t.Key]; got != 35 {
		t.Fatalf("typed 35, kept %v (%v)", got, saved().Thresholds)
	}
	set("2")
	if got := saved().Thresholds[k.d.Name][vs.t.Key]; got != vs.t.Min || vs.note == "" {
		t.Fatalf("typed 2 under %v: kept %v, note %q", vs.t.Min, got, vs.note)
	}
	set(numberText(vs.t.Default, vs.t.Integer))
	if len(saved().Thresholds) != 0 || vs.note != "" {
		t.Fatalf("the default typed is still an override: %v, note %q", saved().Thresholds, vs.note)
	}
	set("40")
	h.clickSettings(mid(vs.resetAt))
	if len(saved().Thresholds) != 0 || vs.ed.Text() != numberText(vs.t.Default, vs.t.Integer) {
		t.Fatalf("Reset left %v, the field %q", saved().Thresholds, vs.ed.Text())
	}
}
