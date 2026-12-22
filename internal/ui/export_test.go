package ui

import (
	"bufio"
	"encoding/binary"
	"errors"
	"image"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/pointer"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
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

// shownPackets is what the shared count says is shown, of the selection if there is one. It waits
// for the count of what is indexed now, which may run off the frame.
func shownPackets(h *harness) (n int64) {
	h.t.Helper()
	counted := func() bool {
		tot := h.v.totals()
		return tot != nil && tot.done && tot.filter == h.v.filter && tot.changes == h.v.view().Changes()
	}
	if !counted() {
		eventually(h.t, "what is shown was never counted", func() bool { h.frame(); return counted() })
	}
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
	cleanHandoffDir(h.v.hooks.handoffDir) // a start within the minute: perhaps another PulseMap's
	if _, err := os.Stat(started[1]); err != nil {
		t.Error("a start deleted a hand-off younger than a minute")
	}
	old := time.Now().Add(-2 * handoffGrace)
	os.Chtimes(started[1], old, old)
	cleanHandoffDir(h.v.hooks.handoffDir) // the next start
	if _, err := os.Stat(started[1]); err == nil {
		t.Error("the next start left the earlier hand-off")
	}
	if n := filepath.Base(started[0]); !strings.HasPrefix(n, "pulsemap-handoff-small-") || filepath.Ext(n) != ".pcap" {
		t.Errorf("hand-off name %q", n)
	}

	// Not found: where it looked, and nothing written.
	h.v.hooks.findWireshark = func() (string, []string) {
		return "", []string{"App Paths", `%ProgramFiles%\Wireshark`, "PATH"}
	}
	h.run("Open in Wireshark")
	h.waitExport()
	if h.v.notice.text != `Wireshark wasn't found in App Paths, %ProgramFiles%\Wireshark or PATH` {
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

// blockingSave is a Save dialog that stays up until answered.
func blockingSave(h *harness) (answer chan string) {
	answer = make(chan string)
	h.v.hooks.pickSave = func(uintptr, string) (string, error) { return <-answer, nil }
	return answer
}

// While the dialog is up: Cancel export writes nothing; a filter replaced or cleared doesn't
// change what is written, and the old filter's view is released once the export ends; closing
// the window waits for the export and writes nothing.
func TestExportWhileThingsChange(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.pcap")

	// Cancelled while the dialog is up.
	answer := blockingSave(h)
	h.run("Export shown packets…")
	h.run("Cancel export")
	answer <- dst
	h.waitExport()
	if _, err := os.Stat(dst); err == nil || h.v.notice.text != "Export cancelled" {
		t.Fatalf("cancelled: file %v, bar %q", err, h.v.notice.text)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("cancelled: %d files left", len(ents))
	}

	// The filter replaced, then cleared, while the dialog is up: udp's packets are written.
	h.v.filterBar.setText("udp")
	h.v.applyFilter()
	h.waitFilter()
	udp := shownPackets(h)
	old := h.v.fview
	for _, next := range []string{"tcp", ""} {
		answer = blockingSave(h)
		h.v.filterBar.setText("udp")
		h.v.applyFilter()
		h.waitFilter()
		old = h.v.fview
		h.run("Export shown packets…")
		h.v.filterBar.setText(next)
		h.v.applyFilter()
		if old.Activity(h.v.capture.Span(), 1)[0].Packets == 0 {
			t.Fatalf("%q: the exported view was released before the export ended", next)
		}
		answer <- dst
		h.waitExport()
		if got := packetsIn(t, dst); got != udp {
			t.Fatalf("filter changed to %q meanwhile: wrote %d, want udp's %d (bar %q)", next, got, udp, h.v.notice.text)
		}
		if old.Activity(h.v.capture.Span(), 1)[0].Packets != 0 {
			t.Fatalf("%q: the old filter's view outlived the export", next)
		}
	}

	// Closed while the dialog is up.
	os.Remove(dst)
	answer = blockingSave(h)
	h.run("Export shown packets…")
	go func() { time.Sleep(20 * time.Millisecond); answer <- dst }()
	h.v.Close()
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("closed: the export still wrote its file")
	}
}

// TestRenderExportNotice: the bar names every place Wireshark was looked for, at the default size.
func TestRenderExportNotice(t *testing.T) {
	for _, p := range palettes {
		t.Run(p.Name, func(t *testing.T) {
			utcClock(t)
			h := newHarness(t, p, "../../testdata/small.pcap", image.Pt(1280, 800), 0.5)
			h.v.dock = newDock()
			h.v.dock.Close(PaneFindings) // Details with its whole column, as M2 drew it
			h.v.hooks.handoffDir = t.TempDir()
			h.v.hooks.findWireshark = func() (string, []string) { return "", []string{"App Paths", `%ProgramFiles%\Wireshark`, "PATH"} }
			h.run("Open in Wireshark")
			h.waitExport()
			checkGraphRender(t, "export_not_found", p, h.screenshot())
		})
	}
}

// bigCapture writes a capture of n small UDP packets, large enough that it is still indexing just
// after it opens.
func bigCapture(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "big.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 1<<20)
	w := pcapgo.NewWriterNanos(bw)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14+20+8)
	frame[12], frame[13] = 0x08, 0x00                               // IPv4
	frame[14], frame[16+1], frame[22], frame[23] = 0x45, 28, 64, 17 // version, length, TTL, UDP
	copy(frame[26:], []byte{10, 0, 0, 1, 10, 0, 0, 2})
	frame[34], frame[35], frame[36], frame[37], frame[39] = 0x13, 0x88, 0, 53, 8
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range n {
		ci := gopacket.CaptureInfo{Timestamp: t0.Add(time.Duration(i) * time.Microsecond), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	return path
}

// No export or hand-off while indexing (D109): the commands aren't offered, and Details' line
// says to wait and writes nothing.
func TestNoExportWhileIndexing(t *testing.T) {
	path := bigCapture(t, 20_000)
	release := engine.HoldIndexingForTest() // indexing waits until checked, however fast the machine (#31)
	defer release()
	h := newHarness(t, DarkPalette, "", image.Pt(1000, 640), 0.5)
	h.v.hooks.handoffDir = t.TempDir()
	h.v.hooks.findWireshark = func() (string, []string) { return `C:\fake\Wireshark.exe`, nil }
	h.v.hooks.pickSave = func(uintptr, string) (string, error) {
		t.Error("the Save dialog opened while indexing")
		return "", nil
	}
	if err := h.v.Open(path); err != nil {
		t.Fatal(err)
	}
	for h.v.capture == nil {
		h.frame()
	}
	time.Sleep(200 * time.Millisecond) // long enough to index it, were it not held
	if !h.v.indexing() {
		t.Fatal("indexed while held")
	}
	for _, c := range h.v.commands {
		if (strings.HasPrefix(c.title, "Export") || c.title == "Open in Wireshark") && c.available() && h.v.indexing() {
			t.Errorf("%q offered while indexing", c.title)
		}
	}
	h.v.startExport(true) // what Details' "Open in Wireshark" does
	if h.v.export.running || h.v.notice.text != "Wait for indexing to finish before exporting" {
		t.Errorf("hand-off while indexing: running %v, bar %q", h.v.export.running, h.v.notice.text)
	}
	if ents, _ := os.ReadDir(h.v.hooks.handoffDir); len(ents) != 0 {
		t.Errorf("%d files written while indexing", len(ents))
	}
	release()
	h.v.capture.Wait()
	if !h.v.exportable() {
		t.Error("not exportable once indexed")
	}
}

// Hand-off and export names come from a cleaned capture name and the format read, not the
// name's own extension (#18, 9).
func TestExportNames(t *testing.T) {
	for in, want := range map[string]string{
		"small.pcap":             "small",
		"notes.txt:cap.pcap":     "notes.txt_cap",
		"a&calc&.pcap":           "a_calc_",
		"evil.cmd":               "evil",
		"..pcap":                 "capture",
		"résumé trace.pcapng":    "résumé trace",
		strings.Repeat("x", 250): strings.Repeat("x", 80),
	} {
		if got := exportStem(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	dir := t.TempDir()
	for src, want := range map[string]string{"../../testdata/small.pcap": ".pcap", "../../testdata/small.pcapng": ".pcapng"} {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		renamed := filepath.Join(dir, "capture.cmd")
		os.WriteFile(renamed, b, 0o644)
		if got := captureExt(renamed); got != want {
			t.Errorf("%s renamed .cmd: %q, want %q", src, got, want)
		}
	}

	// A capture named like an alternate data stream hands off under a plain name.
	h := newHarness(t, DarkPalette, "../../testdata/small.pcapng", image.Pt(1000, 640), 0.5)
	h.v.name = "notes.txt:cap.cmd"
	h.v.hooks.handoffDir = t.TempDir()
	h.v.hooks.findWireshark = func() (string, []string) { return `C:\fake\Wireshark.exe`, nil }
	var file string
	h.v.hooks.startWireshark = func(_, f string) (func() error, error) { file = f; return func() error { return nil }, nil }
	h.run("Open in Wireshark")
	h.waitExport()
	if n := filepath.Base(file); !strings.HasPrefix(n, "pulsemap-handoff-notes.txt_cap-") || filepath.Ext(n) != ".pcapng" || packetsIn(t, file) == 0 {
		t.Fatalf("handed off %q (bar %q)", file, h.v.notice.text)
	}
	var asked string
	h.v.hooks.pickSave = func(_ uintptr, name string) (string, error) { asked = name; return "", nil }
	h.run("Export shown packets…")
	h.waitExport()
	if asked != "notes.txt_cap-export.pcapng" {
		t.Errorf("the Save dialog offered %q", asked)
	}
}

// The clean-up deletes only its own files, a minute old, and nothing through a junction (#18, 8).
func TestCleanHandoffDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "handoff")
	other := t.TempDir()
	os.MkdirAll(dir, 0o755)
	old := time.Now().Add(-2 * handoffGrace)
	put := func(d, n string, aged bool) string {
		p := filepath.Join(d, n)
		os.WriteFile(p, nil, 0o644)
		if aged {
			os.Chtimes(p, old, old)
		}
		return p
	}
	mine := put(dir, "pulsemap-handoff-a-1.pcap", true)
	leftover := put(dir, ".pulsemap-export-123", true)
	fresh := put(dir, "pulsemap-handoff-b-2.pcap", false)
	notes := put(dir, "notes.txt", true)
	cleanHandoffDir(dir)
	for p, gone := range map[string]bool{mine: true, leftover: true, fresh: false, notes: false} {
		if _, err := os.Stat(p); (err != nil) != gone {
			t.Errorf("%s: gone %v, want %v", filepath.Base(p), err != nil, gone)
		}
	}

	// handoff a junction to another folder: nothing there is touched.
	theirs := put(other, "pulsemap-handoff-c-3.pcap", true)
	link := filepath.Join(t.TempDir(), "handoff")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, other).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}
	cleanHandoffDir(link)
	if _, err := os.Stat(theirs); err != nil {
		t.Error("the clean-up deleted through a junction")
	}
}

// Opening another capture or closing the window doesn't wait on the frame for an export that
// is stopping (#18, 2b): the old capture is closed once the export has stopped, and closing
// gives up after exitWait, leaving the capture to the process's exit.
func TestExportStopsOffTheFrame(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	dst := filepath.Join(t.TempDir(), "out.pcap")
	answer := blockingSave(h)
	h.run("Export shown packets…")
	old := h.v.capture
	opened := make(chan error, 1)
	go func() { opened <- h.v.Open("../../testdata/small.pcapng") }()
	select {
	case err := <-opened:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		answer <- ""
		t.Fatal("opening another capture waited for the export")
	}
	if len(old.Endpoints()) == 0 {
		t.Fatal("the old capture closed while the export still reads it")
	}
	// A third capture before the export has stopped: the second, which nothing reads, closes now.
	second := h.v.capture
	if err := h.v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the second capture was kept", func() bool { return len(second.Endpoints()) == 0 })
	if len(old.Endpoints()) == 0 {
		t.Fatal("the first capture closed under its export")
	}
	answer <- dst
	h.waitExport()
	eventually(t, "the old capture outlived its export", func() bool { return len(old.Endpoints()) == 0 })
	if _, err := os.Stat(dst); err == nil || h.v.notice.text != "Export cancelled: another capture opened" {
		t.Errorf("file %v, bar %q", err, h.v.notice.text)
	}

	// Closing the window with the dialog still up.
	h.v.capture.Wait()
	exitWait = 50 * time.Millisecond
	t.Cleanup(func() { exitWait = 2 * time.Second })
	answer = blockingSave(h)
	h.run("Export shown packets…")
	ended := h.v.export.ended
	t.Cleanup(func() { answer <- dst; <-ended })
	closed := make(chan struct{})
	go func() { h.v.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the window waited for the export")
	}
	if len(h.v.capture.Endpoints()) == 0 {
		t.Error("the capture closed under a running export")
	}
}

// D147(6): the bar's notice stays at least eight seconds and until the next key press or click
// after them; input during the eight seconds doesn't end it.
func TestNoticeStaysUntilInput(t *testing.T) {
	h := newHarness(t, DarkPalette, "../../testdata/small.pcap", image.Pt(1000, 640), 0.5)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	click := func(at time.Time) {
		h.r.Queue(pointer.Event{Kind: pointer.Press, Source: pointer.Mouse, Buttons: pointer.ButtonPrimary, Position: f32.Pt(500, 400)})
		h.frameAt(at)
		h.r.Queue(pointer.Event{Kind: pointer.Release, Source: pointer.Mouse, Position: f32.Pt(500, 400)})
		h.frameAt(at)
	}
	h.v.notify(secrets("Exported 3 packets to out.pcapng", true))
	h.frameAt(t0)
	click(t0.Add(2 * time.Second))
	h.frameAt(t0.Add(time.Minute))
	if h.v.notice.text == "" {
		t.Fatal("gone after a minute with no input since its eight seconds: a click during them ended it")
	}
	click(t0.Add(time.Minute + time.Second))
	if h.v.notice.text != "" {
		t.Fatal("a click after eight seconds left it")
	}

	h.v.notify("Export cancelled", roleMuted)
	h.frameAt(t0)
	h.v.keyDown.Store(true) // what a key press does through the window (app_windows.go)
	h.frameAt(t0.Add(9 * time.Second))
	if h.v.notice.text != "" {
		t.Fatal("a key press after eight seconds left it")
	}
}

// D147(8): Wireshark starts in its own folder, not PulseMap's working folder.
func TestWiresharkCmd(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Wireshark", "Wireshark.exe")
	cmd := wiresharkCmd(exe, `C:\x\a b.pcapng`)
	if cmd.Dir != filepath.Dir(exe) || !slices.Equal(cmd.Args, []string{exe, `C:\x\a b.pcapng`}) {
		t.Fatalf("dir %q args %q", cmd.Dir, cmd.Args)
	}
}

// withSecrets is a copy of small.pcapng with a decryption-secrets block after its first
// interface description.
func withSecrets(t *testing.T, dir string) string {
	b, err := os.ReadFile("../../testdata/small.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	dsb := []byte{0x0a, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0} // type 0xA, 8 bytes of body
	for at := 0; at+12 <= len(b); {
		typ, n := binary.LittleEndian.Uint32(b[at:]), int(binary.LittleEndian.Uint32(b[at+4:]))
		at += n
		if typ == 1 { // the interface description
			b = slices.Concat(b[:at], dsb, b[at:])
			break
		}
	}
	p := filepath.Join(dir, "keys.pcapng")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// hasSecrets reports whether a little-endian pcapng holds a decryption-secrets block.
func hasSecrets(t *testing.T, path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for at := 0; at+12 <= len(b); at += int(binary.LittleEndian.Uint32(b[at+4:])) {
		if binary.LittleEndian.Uint32(b[at:]) == 0x0a {
			return true
		}
	}
	return false
}

// D147(5): "Export without decryption secrets…" writes the same packets without the capture's
// decryption-secrets blocks, through the same Save dialog, and the bar has no secrets warning;
// the plain export still copies them and warns.
func TestExportWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, DarkPalette, withSecrets(t, dir), image.Pt(1000, 640), 0.5)
	var asked string
	dst := filepath.Join(dir, "out.pcapng")
	h.v.hooks.pickSave = func(_ uintptr, name string) (string, error) { asked = name; return dst, nil }
	want := shownPackets(h)
	h.run("Export shown packets…")
	h.waitExport()
	if !hasSecrets(t, dst) || !strings.HasSuffix(h.v.notice.text, "· includes decryption secrets") {
		t.Fatalf("plain export: secrets %v, bar %q", hasSecrets(t, dst), h.v.notice.text)
	}
	h.run("Export without decryption secrets…")
	h.waitExport()
	if asked != "keys-export.pcapng" || hasSecrets(t, dst) || packetsIn(t, dst) != want {
		t.Fatalf("asked %q, secrets %v, %d packets, want %d", asked, hasSecrets(t, dst), packetsIn(t, dst), want)
	}
	if h.v.notice.text != "Exported "+strconv.FormatInt(want, 10)+" packets to out.pcapng" || h.v.notice.role != roleMuted {
		t.Fatalf("bar %q role %v", h.v.notice.text, h.v.notice.role)
	}
}
