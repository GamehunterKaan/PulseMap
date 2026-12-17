package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// consoleHelperEnv, set to a windowed build's path, makes the test binary start it from its own
// console, as a terminal would, and print what reached that console.
const consoleHelperEnv = "PULSEMAP_TEST_CONSOLE"

func init() {
	if exe := os.Getenv(consoleHelperEnv); exe != "" {
		consoleHelper(exe)
		os.Exit(0)
	}
}

// The windowed build writes stderr to the console of the terminal that started it, and keeps a
// stderr that was redirected (D197(3), SPEC §8).
func TestErrorReachesParentConsole(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "pulsemap.exe")
	build := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", exe, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the windowed exe: %v\n%s", err, out)
	}
	const want = "flag provided but not defined: -nope"

	// From a terminal: no stderr handle is passed, and the console is the parent's. The helper
	// runs in a console of its own with no window (CREATE_NO_WINDOW), so nothing shows on screen.
	helper := exec.Command(os.Args[0])
	helper.Env = append(os.Environ(), consoleHelperEnv+"="+exe)
	helper.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	out, err := helper.Output()
	if err != nil || !strings.Contains(string(out), "exit 2\n") || !strings.Contains(string(out), want) {
		t.Errorf("from a console: %v, saw:\n%s", err, out)
	}

	// Redirected: stderr goes where it was sent, not to a console.
	var stderr bytes.Buffer
	cmd := exec.Command(exe, "--nope")
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil || !strings.Contains(stderr.String(), want) {
		t.Errorf("redirected: %v, stderr %q", err, stderr.String())
	}
}

// consoleHelper starts exe with --nope and no standard handles, waits for it, and prints its exit
// code and the text of this process's console.
func consoleHelper(exe string) {
	k32 := syscall.NewLazyDLL("kernel32.dll")
	readChars := k32.NewProc("ReadConsoleOutputCharacterW")
	_, h, err := syscall.StartProcess(exe, []string{exe, "--nope"}, &syscall.ProcAttr{Files: []uintptr{0, 0, 0}})
	if err != nil {
		fmt.Println("start:", err)
		return
	}
	syscall.WaitForSingleObject(syscall.Handle(h), syscall.INFINITE)
	var code uint32
	syscall.GetExitCodeProcess(syscall.Handle(h), &code)
	fmt.Printf("exit %d\n", code)
	con, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		fmt.Println("console:", err)
		return
	}
	buf := make([]uint16, 120*50)
	var n uint32
	readChars.Call(con.Fd(), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, uintptr(unsafe.Pointer(&n)))
	fmt.Println(syscall.UTF16ToString(buf[:n]))
}
