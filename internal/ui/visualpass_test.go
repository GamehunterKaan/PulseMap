package ui

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gioui.org/io/key"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The automated visual pass (D213(2)): every pane in front and every menu, in both themes at
// 1280 × 800, on net-small and, when PULSEMAP_CHECK_CAPTURE names one, that capture (Neris for the
// release candidate). PULSEMAP_CHECK_PNG names the folder for the pictures, for the main session's
// review; without it the pass still checks that each menu opens.
func TestVisualPass(t *testing.T) {
	captures := []string{"../../testdata/net-small.pcapng"}
	if c := os.Getenv("PULSEMAP_CHECK_CAPTURE"); c != "" {
		captures = append(captures, c)
	}
	out := os.Getenv("PULSEMAP_CHECK_PNG")
	pals := slices.Clone(palettes[:])
	if out != "" { // and in Windows' contrast themes (D340)
		for name, s := range contrastThemes {
			p := contrastPalette(s)
			p.Name = "observatory-contrast-" + name
			pals = append(pals, p)
		}
	}
	for _, capture := range captures {
		for _, pal := range pals {
			h := detectedIn(t, capture, pal, image.Pt(1280, 800))
			name := strings.TrimSuffix(filepath.Base(capture), filepath.Ext(capture))
			shot := func(step string) {
				t.Helper()
				h.frame()
				if out == "" {
					return
				}
				p := filepath.Join(out, fmt.Sprintf("%s-%s-%s.png", name, pal.Name[len("observatory-"):], step))
				if err := os.MkdirAll(out, 0o755); err != nil {
					t.Fatal(err)
				}
				f, err := os.Create(p)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if err := png.Encode(f, h.screenshot()); err != nil {
					t.Fatal(err)
				}
			}
			shot("00-layout")
			p := h.v.panes[PaneFindings].(*Findings)
			if len(p.shown) > 0 {
				p.pick(0, true) // the strongest finding: its subject selected, so Details and the menus have something
			}
			for i, k := range paneKinds {
				h.v.dock.Show(k)
				h.v.focus = k
				shot(fmt.Sprintf("%02d-pane-%s", i+1, slug(k)))
				if _, ok := h.v.panes[k].(menuer); !ok {
					continue
				}
				openMenu(h, k)
				if !h.v.menu.open {
					t.Errorf("%s, %s: the %s pane's menu didn't open", name, pal.Name, k.Title())
					continue
				}
				shot(fmt.Sprintf("%02d-menu-%s", i+1, slug(k)))
				h.v.menu.open = false
			}
			h.v.dock.Show(PaneGraph)
			h.v.openFieldMenu(h.v.filterBar.at)
			shot("20-menu-filter-field")
			h.v.menu.open = false
			h.v.filterBar.showSheet()
			shot("21-filter-cheat-sheet")
			h.v.filterBar.sheet = false
			h.v.palette.show()
			shot("22-command-list")
		}
	}
}

// openMenu opens pane k's menu as a user would: on the Graph as a right-click on a node, elsewhere
// Shift+F10 at the keyboard cursor, moved down until it is on an item.
func openMenu(h *harness, k PaneKind) {
	if k == PaneGraph {
		g := &h.v.graph
		for _, r := range h.v.dockUI.panes {
			if r.kind != k {
				continue
			}
			for i := range g.scr { // the first node a right-click opens a menu on: not under the legend
				if !g.visible(int32(i)) {
					continue
				}
				q := g.scr[i]
				if q.X < 20 || q.Y < 20 || q.X > float32(r.r.Dx()-20) || q.Y > float32(r.r.Dy()-20) {
					continue
				}
				local := image.Pt(int(q.X), int(q.Y))
				if it, ok := h.v.panes[k].(menuer).menuAt(local); ok { // what a right-click there does
					h.v.openItemMenu(k, it, r.r.Min.Add(local).Add(image.Pt(0, h.v.barH)))
					h.frame()
					return
				}
			}
		}
		return
	}
	for range 12 {
		h.v.openFocusedMenu(false)
		h.frame()
		if h.v.menu.open {
			return
		}
		h.press(key.NameDownArrow, 0)
	}
}

// detectedIn opens capture in a pal window of size in the default layout, indexes it, settles the
// Graph's layout and pauses mid-capture as newHarness does, and waits for its findings.
func detectedIn(t *testing.T, capture string, pal Palette, size image.Point) *harness {
	t.Helper()
	v := NewView(NewTheme(pal))
	v.scan.still = true // the shared counts are made on the frame goroutine, at once
	t.Cleanup(v.Close)
	if err := v.Open(capture); err != nil {
		t.Fatal(err)
	}
	v.capture.Wait()
	v.graph.settle(v.capture)
	span := v.capture.Span()
	v.playing, v.started = false, true
	v.playhead = span.Start + (span.End-span.Start)/2
	h := &harness{t: t, v: v, size: size}
	p := v.panes[PaneFindings].(*Findings)
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(time.Millisecond) {
		h.frame()
		list, _, st := v.capture.Findings()
		if st.Phase == engine.FindingsDone && p.rows != nil && sameList(p.rows.list, list) {
			return h
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: findings not done", capture)
		}
	}
}

// slug is a pane's title for a file name: "detection-settings".
func slug(k PaneKind) string { return strings.ReplaceAll(strings.ToLower(k.Title()), " ", "-") }
