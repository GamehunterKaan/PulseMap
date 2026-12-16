package ui

import (
	"image"
	"testing"
	"time"

	"gioui.org/io/key"
	"gioui.org/layout"
)

// typeFilter types s at the end of the filter field, which has the caret.
func (h *harness) typeFilter(s string) {
	for _, r := range s {
		n := h.v.filterBar.editor.Len()
		h.r.Queue(key.EditEvent{Range: key.Range{Start: n, End: n}, Text: string(r)})
		h.frame()
	}
	h.frame()
}

// waitFilter waits for the filter's pass to catch up, then draws a frame.
func (h *harness) waitFilter() {
	h.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !h.v.fview.Progress().Done; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			h.t.Fatal("the filter's pass never caught up")
		}
	}
	h.frame()
}

// The filter bar (D120, S6): Ctrl+F gives it the caret, it takes Space, each keystroke parses,
// Enter applies only a valid filter, every pane's counts then go through it, ↑ recalls, Enter on
// an empty field clears, and Escape leaves the field without clearing the selection.
func TestFilterBar(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	all := h.v.capture.Activity(h.v.capture.Span(), 1)[0].Packets
	h.press("F", key.ModShortcut)
	h.press(key.NameSpace, 0)
	h.typeFilter("tcp and host 10.0.0")
	if h.v.playing {
		t.Fatal("Space toggled playback while the filter field had the caret")
	}
	f := &h.v.filterBar
	if f.err == nil || f.err.Pos != len("tcp and host ") {
		t.Fatalf("error %+v for %q", f.err, f.editor.Text())
	}
	h.press(key.NameReturn, 0)
	if h.v.filter != nil {
		t.Fatal("Enter applied a filter that doesn't parse")
	}
	h.typeFilter(".1")
	if f.err != nil {
		t.Fatalf("still an error: %+v", f.err)
	}
	h.press(key.NameReturn, 0)
	if h.v.filter == nil || h.v.filter.String() != "tcp and host 10.0.0.1" || h.v.view() == h.v.capture.View {
		t.Fatal("Enter didn't apply the filter")
	}
	fv := h.v.fview
	h.press(key.NameReturn, 0)
	if h.v.fview != fv {
		t.Fatal("Enter on the filter in effect started another pass")
	}
	h.waitFilter()
	h.frame()
	want := h.v.view().Activity(h.v.capture.Span(), 1)[0].Packets
	var got int64
	for _, fa := range h.v.totals().flows {
		got += fa.Packets
	}
	if want == 0 || want >= all || got != want || h.v.totals().filter != h.v.filter {
		t.Fatalf("filtered: %d packets in the shared count, %d in the view, %d in all", got, want, all)
	}

	// Escape leaves the field; the selection stays, and Space plays again.
	h.v.selectOnly(selEndpoints, 0)
	h.press(key.NameEscape, 0)
	if h.v.filterBar.typing(layout.Context{Source: h.r.Source()}) || h.v.sel.count() != 1 {
		t.Fatalf("Escape in the field: typing %v, %d selected", h.v.filterBar.typing(layout.Context{Source: h.r.Source()}), h.v.sel.count())
	}
	h.press(key.NameSpace, 0)
	if !h.v.playing {
		t.Fatal("Space doesn't play once the field is left")
	}
	h.v.playing = false

	// Clearing the text and pressing Enter clears the filter; ↑ brings it back.
	h.press("F", key.ModShortcut)
	h.v.filterBar.setText("")
	h.press(key.NameReturn, 0)
	if h.v.filter != nil || h.v.view() != h.v.capture.View {
		t.Fatal("Enter on an empty field didn't clear the filter")
	}
	h.press(key.NameUpArrow, 0)
	if got := f.editor.Text(); got != "tcp and host 10.0.0.1" {
		t.Fatalf("↑ recalled %q", got)
	}
	h.press(key.NameReturn, 0)
	h.run("Clear filter")
	if h.v.filter != nil || f.editor.Text() != "" {
		t.Fatal("Clear filter")
	}
}

// Headless render check: the filter field with an error, its token underlined and the message
// below; and with a filter in effect.
func TestRenderFilterBar(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
			h.press("F", key.ModShortcut)
			h.typeFilter("tcp and hots 10.0.0.1")
			checkRender(t, "filter_error", p, h.screenshot())
			h.v.filterBar.setText("udp")
			h.press(key.NameReturn, 0)
			h.waitFilter()
			h.press(key.NameEscape, 0)
			checkRender(t, "filter_applied", p, h.screenshot())
		})
	}
}
