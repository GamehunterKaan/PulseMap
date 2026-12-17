package ui

import (
	"context"
	"image"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/pointer"
	"gioui.org/widget"

	updates "github.com/GamehunterKaan/PulseMap/internal/update"
)

// fakeUpdates stands in for the network and the browser.
type fakeUpdates struct {
	calls     atomic.Int32
	rel       updates.Release
	newer     bool
	opened    []string
	dismissed string
}

func (f *fakeUpdates) use(h *harness, dir, version string) {
	v := h.v
	v.hooks.checkUpdate = func(context.Context, string, string) (updates.Release, bool, error) {
		f.calls.Add(1)
		return f.rel, f.newer, nil
	}
	v.hooks.openURL = func(u string) error { f.opened = append(f.opened, u); return nil }
	v.hooks.dismissedUpdate = func(string) string { return f.dismissed }
	v.hooks.dismissUpdate = func(_, ver string) error { f.dismissed = ver; return nil }
	v.UseUpdates(dir, version)
}

// answered frames until the check started this launch has answered and the answer is taken.
func answered(t *testing.T, h *harness) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		h.frame()
		if u := &h.v.upd; u.started && len(u.done) == 0 && u.taken {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the check never answered")
		}
	}
}

// stripText is what the strip says this frame, "" when it isn't shown.
func stripText(h *harness) string {
	var texts []shownText
	textLog = &texts
	defer func() { textLog = nil }()
	h.frame()
	for _, x := range texts {
		if x.whole == updateAsk || len(x.whole) > 9 && x.whole[:9] == "PulseMap " {
			return x.whole
		}
	}
	return ""
}

func (h *harness) clickButton(c *widget.Clickable) {
	h.t.Helper()
	r, ok := h.v.upd.at[c]
	if !ok {
		h.t.Fatal("the button isn't drawn")
	}
	c2 := r.Min.Add(r.Max).Div(2)
	h.click(f32.Pt(float32(c2.X), float32(c2.Y)), 0)
}

// The first-launch question (D210(1)): a strip under the toolbar pushing the panes down; no
// check while it waits. "No thanks" records the answer and the strip goes; the command turns the
// check on, and it runs once, off the frame; the next launch asks nothing and checks only after
// its first frame.
func TestUpdateQuestion(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
	h.frame()
	base := h.v.barH
	var f fakeUpdates
	f.use(h, dir, "1.0.0")
	if got := stripText(h); got != updateAsk || h.v.barH != base+updateStripH {
		t.Fatalf("strip %q, the panes start at %d, want %d", got, h.v.barH, base+updateStripH)
	}
	h.clickButton(&h.v.upd.no)
	if s := updates.Load(dir); !s.Asked || s.On {
		t.Fatalf("No thanks: %+v", s)
	}
	if got := stripText(h); got != "" || h.v.barH != base {
		t.Fatalf("after the answer: strip %q, panes at %d", got, h.v.barH)
	}
	if f.calls.Load() != 0 {
		t.Fatal("checked while off")
	}
	h.run("Check for updates daily")
	answered(t, h)
	if s := updates.Load(dir); !s.On || f.calls.Load() != 1 {
		t.Fatalf("the command: %+v, %d checks", s, f.calls.Load())
	}
	if !slices.ContainsFunc(h.v.commands, func(c command) bool { return c.title == "Check for updates daily" && c.ticked() }) {
		t.Fatal("the command isn't ticked while on")
	}

	h2 := newHarness(t, DarkPalette, "", image.Pt(1280, 800), 0.5)
	var f2 fakeUpdates
	f2.use(h2, dir, "1.0.0")
	if got := stripText(h2); got != "" || h2.v.upd.started {
		t.Fatalf("next launch, first frame: strip %q, started %v", got, h2.v.upd.started)
	}
	h2.frame()
	if !h2.v.upd.started {
		t.Fatal("no check after the first frame")
	}
}

// The notice (D210(3)): a newer release shows "PulseMap <version> is out."; Open release page
// opens only the link internal/update built; Dismiss hides it until a newer one.
func TestUpdateNotice(t *testing.T) {
	dir := t.TempDir()
	if err := updates.SetChoice(dir, true); err != nil {
		t.Fatal(err)
	}
	const link = "https://github.com/GamehunterKaan/PulseMap/releases/tag/v1.2.0"
	launch := func(f *fakeUpdates) (*harness, string) {
		h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
		f.use(h, dir, "1.0.0")
		answered(t, h)
		return h, stripText(h)
	}
	f := fakeUpdates{rel: updates.Release{Version: "1.2.0", URL: link}, newer: true}
	h, got := launch(&f)
	if got != "PulseMap 1.2.0 is out." {
		t.Fatalf("strip %q", got)
	}
	h.clickButton(&h.v.upd.open)
	if !slices.Equal(f.opened, []string{link}) {
		t.Fatalf("opened %q", f.opened)
	}
	h.clickButton(&h.v.upd.dismiss)
	if got := stripText(h); got != "" || f.dismissed != "1.2.0" {
		t.Fatalf("dismissed: strip %q, kept %q", got, f.dismissed)
	}
	if _, got := launch(&f); got != "" {
		t.Fatalf("relaunched, 1.2.0 dismissed: %q", got)
	}
	f.rel = updates.Release{Version: "1.3.0", URL: "https://github.com/GamehunterKaan/PulseMap/releases/tag/v1.3.0"}
	if _, got := launch(&f); got != "PulseMap 1.3.0 is out." {
		t.Fatalf("a newer one: %q", got)
	}
	f.rel, f.opened = updates.Release{Version: "1.4.0", URL: "https://example.com/v1.4.0"}, nil
	h, _ = launch(&f)
	h.clickButton(&h.v.upd.open)
	if len(f.opened) != 0 {
		t.Fatalf("opened a link internal/update didn't build: %q", f.opened)
	}
}

func TestReleaseLink(t *testing.T) {
	for url, want := range map[string]bool{
		"https://github.com/GamehunterKaan/PulseMap/releases/tag/v1.2.0":      true,
		"https://github.com/GamehunterKaan/PulseMap/releases/tag/v":           false,
		"https://github.com/GamehunterKaan/PulseMap/releases/tag/v1.2.0/../x": false,
		"https://github.com/GamehunterKaan/PulseMap/releases/tag/v1.2.0 x":    false,
		"https://example.com/releases/tag/v1.2.0":                             false,
	} {
		if releaseLink(url) != want {
			t.Errorf("%q: %v", url, !want)
		}
	}
}

// The strip asking and telling, in both themes.
func TestRenderUpdateStrip(t *testing.T) {
	for _, pal := range []Palette{DarkPalette, LightPalette} {
		t.Run(pal.Name, func(t *testing.T) {
			h := newHarness(t, pal, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
			f := fakeUpdates{rel: updates.Release{Version: "1.2.0", URL: "https://github.com/GamehunterKaan/PulseMap/releases/tag/v1.2.0"}, newer: true}
			dir := t.TempDir()
			f.use(h, dir, "1.0.0")
			h.frame()
			checkRender(t, "update_question", pal, h.screenshot())
			h.clickButton(&h.v.upd.yes)
			answered(t, h)
			h.r.Queue(pointer.Event{Kind: pointer.Move, Source: pointer.Mouse, Position: f32.Pt(640, 400)}) // off the buttons
			h.frame()
			checkRender(t, "update_notice", pal, h.screenshot())
		})
	}
}
