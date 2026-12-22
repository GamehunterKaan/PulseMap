package ui

import (
	"image"
	"strings"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// A capture whose indexer doesn't notice a cancel, as one on a stalled network share, never holds
// the frame (#82): not "Cancel", not opening another capture; and closing the window gives up on it
// after exitWait. What was cancelled can't be exported until indexing has stopped.
func TestStalledIndexingNeverHoldsTheFrame(t *testing.T) {
	const net = "../../testdata/net-small.pcapng"
	quick := func(what string, limit time.Duration, f func()) {
		t.Helper()
		start := time.Now()
		done := make(chan struct{})
		go func() { f(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal(what + " waits for the indexer")
		}
		if d := time.Since(start); d > limit {
			t.Fatalf("%s took %v", what, d)
		}
	}
	h := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0)
	release := engine.StallIndexingForTest()
	defer release()
	if err := h.v.Open(net); err != nil {
		t.Fatal(err)
	}
	h.frame()
	first := h.v.capture
	quick("Cancel", time.Second, func() { h.run("Cancel indexing") })
	if s, _ := h.v.status(); h.v.indexing() || !strings.Contains(s, "indexing cancelled") {
		t.Fatalf("after Cancel: indexing %v, status %q", h.v.indexing(), s)
	}
	if h.v.exportable() {
		t.Fatal("a capture whose indexing hasn't stopped can be exported")
	}
	quick("opening another capture", time.Second, func() {
		if err := h.v.Open(net); err != nil {
			t.Error(err)
		}
	})
	second := h.v.capture
	release()
	first.Wait()
	second.Wait()
	h.frame()
	if n := second.Stats().IP; n == 0 || !h.v.exportable() {
		t.Fatalf("the second capture: %d packets, exportable %v", n, h.v.exportable())
	}

	// At exit: a stalled indexer is given up on, one that stops is waited for and closed.
	defer func(d time.Duration) { exitWait = d }(exitWait)
	for _, stalled := range []bool{true, false} {
		v := NewView(NewTheme(DarkPalette))
		v.noDetect = true
		release := engine.StallIndexingForTest()
		if !stalled {
			release()
		}
		if err := v.Open(net); err != nil {
			t.Fatal(err)
		}
		exitWait = 10 * time.Second
		if stalled {
			exitWait = 50 * time.Millisecond
		}
		c := v.capture
		quick("closing the window", 5*time.Second, v.Close)
		if !stalled && len(c.Endpoints()) != 0 {
			t.Error("closing the window left the capture open")
		}
		release()
		c.Close()
	}
}
