package ui

import (
	"fmt"
	"image"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gioui.org/io/key"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// udpCapture writes a capture of one UDP packet a second between each pair of IPv4 addresses.
func udpCapture(t *testing.T, pairs ...[2]string) string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "udp.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i, p := range pairs {
		frame := make([]byte, 14+20+8)
		frame[12], frame[14], frame[17], frame[22], frame[23] = 0x08, 0x45, 28, 64, 17
		copy(frame[26:], netip.MustParseAddr(p[0]).AsSlice())
		copy(frame[30:], netip.MustParseAddr(p[1]).AsSlice())
		frame[34], frame[35], frame[37], frame[39] = 0x13, 0x88, 53, 8 // port 5000 to 53
		at := time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}, frame); err != nil {
			t.Fatal(err)
		}
	}
	return f.Name()
}

// Resuming with Space goes on from where it paused (#79): a paused window draws no frames, and the
// time since the last one must not count as played.
func TestResumeAfterPause(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.1)
	now := time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
	h.frameAt(now)
	paused := h.v.playhead
	now = now.Add(5 * time.Second) // idle: nothing to draw
	h.r.Queue(key.Event{Name: key.NameSpace, State: key.Press})
	h.frameAt(now)
	if h.v.playhead != paused || !h.v.playing {
		t.Fatalf("resumed after 5 s: playhead %v from %v, playing %v", h.v.playhead, paused, h.v.playing)
	}
	h.frameAt(now.Add(100 * time.Millisecond))
	if got := h.v.playhead - paused; got != 100*time.Millisecond {
		t.Fatalf("100 ms after resuming at 1× it moved %v", got)
	}
}

// The bar counts the capture that is open, also when it has as many packets as the one before (#84).
func TestBarCountsTheOpenCapture(t *testing.T) {
	one := udpCapture(t, [2]string{"10.0.0.1", "10.0.0.2"}, [2]string{"10.0.0.1", "10.0.0.2"}, [2]string{"10.0.0.1", "10.0.0.2"})
	three := udpCapture(t, [2]string{"10.0.0.1", "10.0.0.2"}, [2]string{"10.0.0.3", "10.0.0.4"}, [2]string{"10.0.0.5", "10.0.0.6"})
	h := newHarness(t, DarkPalette, one, image.Pt(1280, 640), 0)
	for _, c := range []struct {
		path             string
		endpoints, convs int
	}{{one, 2, 1}, {three, 6, 3}} {
		if err := h.v.Open(c.path); err != nil {
			t.Fatal(err)
		}
		h.v.capture.Wait()
		h.frame()
		if s, _ := h.v.status(); !strings.Contains(s, fmt.Sprintf("3 packets · %d endpoints · %d conversations", c.endpoints, c.convs)) {
			t.Errorf("want %d endpoints and %d conversations: %q", c.endpoints, c.convs, s)
		}
	}
}

// The Menu key does nothing while the command list or a menu is open, and nothing later when it
// closes (#97).
func TestMenuKeyWhileTheListIsOpen(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1280, 640), 0)
	h.v.dock = newDock()
	h.v.dock.Show(PaneFlows)
	h.v.focus = PaneFlows
	h.frame()
	h.press("P", key.ModShortcut|key.ModShift)
	h.v.menuKey.Store(true)
	h.frame()
	h.press(key.NameEscape, 0)
	h.frame()
	if h.v.palette.open || h.v.menu.open {
		t.Fatalf("after Escape: list %v, menu %v", h.v.palette.open, h.v.menu.open)
	}
	h.v.menuKey.Store(true)
	h.frame()
	if !h.v.menu.open {
		t.Fatal("the Menu key opens no menu")
	}
}
