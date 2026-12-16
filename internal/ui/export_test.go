package ui

import (
	"errors"
	"image"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// waitExport draws frames until the running export has reported.
func (h *harness) waitExport() {
	h.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); h.v.export.running; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			h.t.Fatal("the export never finished")
		}
		h.frame()
	}
	h.frame()
}

// packetsIn opens a written capture and counts its packets.
func packetsIn(t *testing.T, path string) int64 {
	t.Helper()
	c, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	return c.Stats().IP
}

// shownPackets is what the shared count says is shown, of the selection if there is one.
func shownPackets(h *harness) (n int64) {
	tot := h.v.totals()
	for _, fa := range tot.flows {
		f := h.v.capture.Flows()[fa.Flow]
		switch h.v.sel.kind {
		case selNone:
		case selEndpoints:
			if !h.v.sel.has(selEndpoints, uint32(f.A)) && !h.v.sel.has(selEndpoints, uint32(f.B)) {
				continue
			}
		case selConversations:
			if !h.v.sel.has(selConversations, uint32(f.Conv)) {
				continue
			}
		case selFlows:
			if !h.v.sel.has(selFlows, uint32(fa.Flow)) {
				continue
			}
		}
		n += fa.Packets
	}
	return n
}

// Export writes what is shown: the filter's, the selection's and the window's packets, and says
// so in the bar; a cancelled dialog does nothing.
func TestExport(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.pcap")
	var asked string
	h.v.hooks.pickSave = func(_ uintptr, name string) (string, error) { asked = name; return dst, nil }

	// A filter.
	h.v.filterBar.setText("udp")
	h.v.applyFilter()
	h.waitFilter()
	h.run("Export shown packets…")
	h.waitExport()
	want := shownPackets(h)
	if asked != "small-export.pcap" || packetsIn(t, dst) != want || want == 0 {
		t.Fatalf("udp: asked %q, wrote %d packets, want %d", asked, packetsIn(t, dst), want)
	}
	if h.v.notice.text != "Exported "+strconv.FormatInt(want, 10)+" packets to out.pcap" {
		t.Errorf("bar: %q", h.v.notice.text)
	}

	// A selection in half the window.
	h.v.clearFilter()
	conv := h.v.totals().convs[0].Conv
	h.v.selectOnly(selConversations, uint32(conv))
	span := h.v.capture.Span()
	h.v.setWindow(engine.Window{Start: span.Start, End: span.Start + (span.End-span.Start)/2})
	for range 5 {
		h.frame()
	}
	h.run("Export selected packets…")
	h.waitExport()
	if want := shownPackets(h); packetsIn(t, dst) != want || want == 0 {
		t.Fatalf("a conversation in half the window: wrote %d, want %d", packetsIn(t, dst), want)
	}

	// The dialog cancelled: nothing said, nothing written.
	os.Remove(dst)
	h.v.notice = notice{}
	h.v.hooks.pickSave = func(uintptr, string) (string, error) { return "", nil }
	h.run("Export selected packets…")
	h.waitExport()
	if _, err := os.Stat(dst); err == nil || h.v.notice.text != "" {
		t.Fatalf("cancelled dialog: file %v, bar %q", err, h.v.notice.text)
	}

	// Not while indexing: an unzoomed window is the span so far.
	if !h.v.exportable() {
		t.Fatal("not exportable once indexed")
	}
}

// Open in Wireshark exports to the hand-off folder and starts Wireshark on that file; at exit a
// file whose Wireshark has exited is deleted and one still open is kept; not found says where.
func TestOpenInWireshark(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	h.v.hooks.handoffDir = t.TempDir()
	var mu sync.Mutex
	var started []string
	exit := map[string]chan struct{}{}
	h.v.hooks.findWireshark = func() (string, []string) { return `C:\fake\Wireshark.exe`, nil }
	h.v.hooks.startWireshark = func(exe, file string) (func() error, error) {
		mu.Lock()
		defer mu.Unlock()
		started = append(started, file)
		ch := make(chan struct{})
		exit[file] = ch
		return func() error { <-ch; return nil }, nil
	}
	h.run("Open in Wireshark")
	h.waitExport()
	h.run("Open in Wireshark")
	h.waitExport()
	if len(started) != 2 || started[0] == started[1] || filepath.Dir(started[0]) != h.v.hooks.handoffDir {
		t.Fatalf("started %v", started)
	}
	all := shownPackets(h)
	if packetsIn(t, started[0]) != all {
		t.Fatalf("handed off %d packets, want %d", packetsIn(t, started[0]), all)
	}
	if !strings.HasPrefix(h.v.notice.text, "Opened "+strconv.FormatInt(all, 10)+" packets in Wireshark") {
		t.Errorf("bar: %q", h.v.notice.text)
	}

	// The first Wireshark exits; the second is still open at exit.
	close(exit[started[0]])
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		h.v.handoffs.mu.Lock()
		exited := h.v.handoffs.files[started[0]]
		h.v.handoffs.mu.Unlock()
		if exited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the exit was never noticed")
		}
	}
	h.v.handoffs.cleanAtExit()
	if _, err := os.Stat(started[0]); err == nil {
		t.Error("the exited Wireshark's file is still there")
	}
	if _, err := os.Stat(started[1]); err != nil {
		t.Error("the open Wireshark's file was deleted")
	}
	cleanHandoffDir(h.v.hooks.handoffDir) // the next start
	if _, err := os.Stat(started[1]); err == nil {
		t.Error("the next start left the earlier hand-off")
	}

	// Not found: where it looked, and nothing written.
	h.v.hooks.findWireshark = func() (string, []string) {
		return "", []string{"App Paths (HKLM, HKCU)", `C:\Program Files\Wireshark`, "PATH"}
	}
	h.run("Open in Wireshark")
	h.waitExport()
	if h.v.notice.text != `Wireshark wasn't found: looked in App Paths (HKLM, HKCU), C:\Program Files\Wireshark, PATH` {
		t.Errorf("not found: %q", h.v.notice.text)
	}
	if ents, _ := os.ReadDir(h.v.hooks.handoffDir); len(ents) != 0 {
		t.Errorf("not found, yet %d files written", len(ents))
	}

	// A launch that fails leaves no file.
	h.v.hooks.findWireshark = func() (string, []string) { return `C:\fake\Wireshark.exe`, nil }
	h.v.hooks.startWireshark = func(string, string) (func() error, error) { return nil, errors.New("access denied") }
	h.run("Open in Wireshark")
	h.waitExport()
	if ents, _ := os.ReadDir(h.v.hooks.handoffDir); len(ents) != 0 || !strings.Contains(h.v.notice.text, "couldn't start Wireshark") {
		t.Errorf("failed launch: %d files, bar %q", len(ents), h.v.notice.text)
	}
}
