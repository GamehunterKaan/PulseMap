package ui

import (
	"image"
	"os"
	"path/filepath"
	"testing"
)

// D147(4): while another program holds the capture open for writing, the engine refuses the
// export and the bar says why in our words, for an export and for a hand-off; once it closes the
// export goes ahead.
func TestExportRefusedWhileWritten(t *testing.T) {
	src, err := os.ReadFile("../../testdata/small.pcap")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	capture := filepath.Join(dir, "live.pcap")
	if err := os.WriteFile(capture, src, 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, DarkPalette, capture, image.Pt(1000, 640), 0.5)
	dst := filepath.Join(dir, "out.pcap")
	h.v.hooks.pickSave = func(uintptr, string) (string, error) { return dst, nil }
	h.v.hooks.handoffDir = filepath.Join(dir, "handoff")
	h.v.hooks.findWireshark = func() (string, []string) { return `C:\nowhere\Wireshark.exe`, nil }
	writer, err := os.OpenFile(capture, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := "Can't export while another program is writing live.pcap: close it and try again"
	for _, cmd := range []string{"Export shown packets…", "Open in Wireshark"} {
		h.run(cmd)
		h.waitExport()
		if h.v.notice.text != want {
			t.Errorf("%s: bar %q", cmd, h.v.notice.text)
		}
	}
	if _, err := os.Stat(dst); err == nil {
		t.Error("a refused export left a file")
	}
	if ents, _ := os.ReadDir(h.v.hooks.handoffDir); len(ents) != 0 {
		t.Errorf("a refused hand-off left %d files", len(ents))
	}
	writer.Close()
	h.run("Export shown packets…")
	h.waitExport()
	if packetsIn(t, dst) == 0 {
		t.Fatalf("after the writer closed: bar %q", h.v.notice.text)
	}
}
