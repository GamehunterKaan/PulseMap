package ui

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// windowDLLs are the DLLs the window loads by name.
func windowDLLs() map[string]interface {
	Load() error
	Handle() uintptr
} {
	return map[string]interface {
		Load() error
		Handle() uintptr
	}{"user32.dll": user32, "comdlg32.dll": comdlg32, "shell32.dll": shell32, "advapi32.dll": advapi32,
		"kernel32.dll": kernel32, "dwmapi.dll": dwmapi}
}

// Every DLL the window loads by name comes from System32, never from the exe's folder (#35): a copy
// of this test binary runs in a folder where each name is planted (a renamed copy of System32's
// version.dll) and reports where each module was loaded from.
func TestDLLsFromSystem32(t *testing.T) {
	if os.Getenv("PULSEMAP_DLL_CHILD") != "" {
		return // the child runs TestDLLChild alone
	}
	sys32, err := windowsSystemDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "ui.test.exe")
	copyFile(t, self, exe)
	for name := range windowDLLs() {
		copyFile(t, filepath.Join(sys32, "version.dll"), filepath.Join(dir, name))
	}
	cmd := exec.Command(exe, "-test.run=^TestDLLChild$", "-test.v")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PULSEMAP_DLL_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	seen := 0
	for _, line := range strings.Split(string(out), "\n") {
		_, rest, ok := strings.Cut(line, ": dll ") // after the log line's file:line
		name, path, ok2 := strings.Cut(strings.TrimSpace(rest), " from ")
		if !ok || !ok2 {
			continue
		}
		seen++
		if !strings.EqualFold(filepath.Dir(path), sys32) {
			t.Errorf("%s loaded from %s, not System32", name, path)
		}
	}
	if seen != len(windowDLLs()) {
		t.Fatalf("the child reported %d of %d DLLs:\n%s", seen, len(windowDLLs()), out)
	}
}

// TestDLLChild is TestDLLsFromSystem32's child: it loads each DLL and prints the module's path.
func TestDLLChild(t *testing.T) {
	if os.Getenv("PULSEMAP_DLL_CHILD") == "" {
		t.Skip("run by TestDLLsFromSystem32")
	}
	getModuleFileNameW := syscall.NewLazyDLL("kernel32.dll").NewProc("GetModuleFileNameW")
	for name, d := range windowDLLs() {
		if err := d.Load(); err != nil {
			t.Logf("dll %s from <not loaded: %v>", name, err)
			continue
		}
		buf := make([]uint16, syscall.MAX_PATH)
		n, _, _ := getModuleFileNameW.Call(d.Handle(), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		t.Logf("dll %s from %s", name, syscall.UTF16ToString(buf[:n]))
	}
}

func windowsSystemDir() (string, error) {
	buf := make([]uint16, syscall.MAX_PATH)
	n, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return "", err
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}
