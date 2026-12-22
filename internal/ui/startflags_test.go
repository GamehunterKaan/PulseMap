package ui

import (
	"image"
	"strings"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func TestParseAt(t *testing.T) {
	for s, want := range map[string]time.Duration{
		"90":         90 * time.Second,
		"1.5":        1500 * time.Millisecond,
		"1:30":       90 * time.Second,
		"1:02:03.5":  time.Hour + 2*time.Minute + 3500*time.Millisecond,
		" 0:00.250 ": 250 * time.Millisecond,
	} {
		if a, err := parseAt(s); err != nil || !a.clock.IsZero() || a.offset != want {
			t.Errorf("%q: %+v, %v", s, a, err)
		}
	}
	a, err := parseAt("2026-01-01T12:00:05Z")
	if err != nil || !a.clock.Equal(time.Date(2026, 1, 1, 12, 0, 5, 0, time.UTC)) {
		t.Errorf("RFC 3339: %+v, %v", a, err)
	}
	a, err = parseAt("2026-01-01T12:00:05.5")
	if err != nil || !a.clock.Equal(time.Date(2026, 1, 1, 12, 0, 5, 5e8, time.Local)) {
		t.Errorf("RFC 3339 without a zone is local: %+v, %v", a, err)
	}
	for _, s := range []string{"", "x", "1:2:3:4", "-5", "1e3", "1:-2", "2026-01-01T25:00:00Z", "1::2",
		// The untrusted-input review (#18, 11): NaN, Inf, hex floats and overflowing hours.
		"NaN", "1:NaN", "Inf", "0x1p4", "1:0x10", ".", "1..2", "4294967295:00:00", "2562048:00:00", "1000001:00:00"} {
		if _, err := parseAt(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// openWith opens capture in h's View after setting the command line's flags, and indexes it.
func (h *harness) openWith(capture string, set func(v *View)) {
	h.t.Helper()
	set(h.v)
	if err := h.v.Open(capture); err != nil {
		h.t.Fatal(err)
	}
	h.v.capture.Wait()
	h.frame()
	h.frame()
}

// --at and --filter (D120, D123): the playhead is placed, a time past the end is clamped with a
// note, a clock time counts from the first packet, a filter is applied, a bad one is left in the
// field with its error and nothing filtered.
func TestStartFlags(t *testing.T) {
	h := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	h.openWith("../../testdata/small.pcap", func(v *View) {
		if err := v.StartAt("1.5"); err != nil {
			t.Fatal(err)
		}
		if err := v.StartFilter("udp"); err != nil {
			t.Fatal(err)
		}
	})
	span := h.v.capture.Span()
	if d := h.v.playhead - (span.Start + 1500*time.Millisecond); d < 0 || d > 100*time.Millisecond {
		t.Fatalf("--at 1.5: playhead %v from %v", h.v.playhead, span.Start)
	}
	if h.v.filter == nil || h.v.filter.String() != "udp" || h.v.filterBar.editor.Text() != "udp" {
		t.Fatal("--filter udp wasn't applied")
	}

	h = newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	h.openWith("../../testdata/small.pcap", func(v *View) {
		v.StartAt("1:00:00")
		if err := v.StartFilter("udp and hots 10.0.0.1"); err == nil {
			t.Fatal("a bad --filter parsed")
		}
	})
	if st, _ := h.v.status(); h.v.playhead != h.v.capture.Span().End || !strings.Contains(st, "after the capture's end") || !strings.Contains(st, "small.pcap · ") {
		t.Fatalf("--at past the end: playhead %v, status %q; want the note after the capture's status", h.v.playhead, st)
	}
	if h.v.filter != nil || h.v.filterBar.err == nil || h.v.filterBar.editor.Text() != "udp and hots 10.0.0.1" {
		t.Fatal("a bad --filter: want the text in the field, its error, nothing filtered")
	}

	// A clock time, and a bad --at shown in the bar.
	h = newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	h.openWith("../../testdata/small.pcap", func(v *View) {})
	at := h.v.capture.Start().Add(time.Second).UTC().Format(time.RFC3339Nano)
	h2 := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	h2.openWith("../../testdata/small.pcap", func(v *View) {
		if err := v.StartAt(at); err != nil {
			t.Fatal(err)
		}
	})
	if d := h2.v.playhead - time.Second; d < -time.Millisecond || d > 100*time.Millisecond {
		t.Fatalf("--at %s: playhead %v, want about 1s after the first packet", at, h2.v.playhead)
	}
	h3 := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	h3.openWith("../../testdata/small.pcap", func(v *View) {
		if err := v.StartAt("soon"); err == nil {
			t.Fatal("--at soon parsed")
		}
	})
	if st, _ := h3.v.status(); !strings.Contains(st, "--at") {
		t.Fatalf("a bad --at isn't in the bar: %q", st)
	}
	// Another capture opens unfiltered, with no note.
	if err := h.v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	h.frame()
	if st, _ := h.v.status(); strings.Contains(st, "--at") || h.v.filterBar.editor.Text() != "" {
		t.Fatalf("after another capture: status %q, field %q", st, h.v.filterBar.editor.Text())
	}
}

// A --at still waiting for indexing to reach it belongs to the first capture: one opened in its
// place starts at its own start, with no note (#83).
func TestStartAtIsForTheFirstCapture(t *testing.T) {
	h := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	if err := h.v.StartAt("1:00:00"); err != nil {
		t.Fatal(err)
	}
	release := engine.HoldIndexingForTest()
	defer release()
	if err := h.v.Open("../../testdata/net-small.pcapng"); err != nil {
		t.Fatal(err)
	}
	h.frame()
	release()
	h.openWith("../../testdata/small.pcap", func(*View) {})
	if st, _ := h.v.status(); h.v.playhead != h.v.capture.Span().Start || strings.Contains(st, "--at") {
		t.Fatalf("the second capture: playhead %v of %v, status %q", h.v.playhead, h.v.capture.Span(), st)
	}
}
