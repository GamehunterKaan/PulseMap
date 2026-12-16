package engine

import (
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
