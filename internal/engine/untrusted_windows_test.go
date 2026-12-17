package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// 10a (#18). A named pipe that never writes is refused at once; reading it for the key would
// block until the pipe closes.
func TestOpenRefusesPipe(t *testing.T) {
	name := `\\.\pipe\pulsemap-test-` + filepath.Base(t.TempDir())
	n16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	create := syscall.NewLazyDLL("kernel32.dll").NewProc("CreateNamedPipeW")
	h, _, e := create.Call(uintptr(unsafe.Pointer(n16)), 3 /* duplex */, 0, 1, 4096, 4096, 0, 0)
	if syscall.Handle(h) == syscall.InvalidHandle {
		t.Fatalf("pipe: %v", e)
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	done := make(chan error, 1)
	go func() {
		c, err := Open(name)
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a file") {
			t.Fatalf("err %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Open still blocked after 3 s")
	}
}

// D147(4). An export is refused while another program holds the capture open for writing.
func TestExportRefusesCaptureInUse(t *testing.T) {
	dir := t.TempDir()
	c := openFile(t, dir, "a.pcap", nPcap(10, 0))
	w, err := os.OpenFile(filepath.Join(dir, "a.pcap"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "out.pcap")
	_, err = c.Export(context.Background(), dst, c.View, everything, ExportOptions{})
	w.Close()
	if !errors.Is(err, ErrCaptureInUse) {
		t.Fatalf("err %v", err)
	}
	if res, err := c.Export(context.Background(), dst, c.View, everything, ExportOptions{}); err != nil || res.Packets != 10 {
		t.Fatalf("after the writer closed: %d packets, err %v", res.Packets, err)
	}
}

// D147(4). The export's own open takes a path past MAX_PATH, as Open does.
func TestExportLongPath(t *testing.T) {
	dir := t.TempDir()
	for range 6 {
		dir = filepath.Join(dir, strings.Repeat("d", 50))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := openFile(t, dir, "a.pcap", nPcap(10, 0))
	if res, err := c.Export(context.Background(), filepath.Join(dir, "out.pcap"), c.View, everything, ExportOptions{}); err != nil || res.Packets != 10 {
		t.Fatalf("%d packets, err %v", res.Packets, err)
	}
}

// D147(4). The extended form the export's open uses for a long path, forced on a short one, so
// the branch a system without long paths takes is run here too.
func TestExportExtendedPath(t *testing.T) {
	if got := extendedPath(`C:\a\b.pcap`); got != `C:\a\b.pcap` {
		t.Errorf("a short path: %s", got)
	}
	defer func(n int) { extendedFrom = n }(extendedFrom)
	extendedFrom = 0
	for in, want := range map[string]string{
		`C:\a\b.pcap`:            `\\?\C:\a\b.pcap`,
		`\\server\share\b.pcap`:  `\\?\UNC\server\share\b.pcap`,
		`\\?\C:\a\b.pcap`:        `\\?\C:\a\b.pcap`,
		`\\?\UNC\s\share\b.pcap`: `\\?\UNC\s\share\b.pcap`,
	} {
		if got := extendedPath(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	dir := t.TempDir()
	c := openFile(t, dir, "a.pcap", nPcap(10, 0))
	if res, err := c.Export(context.Background(), filepath.Join(dir, "out.pcap"), c.View, everything, ExportOptions{}); err != nil || res.Packets != 10 {
		t.Fatalf("%d packets, err %v", res.Packets, err)
	}
}
