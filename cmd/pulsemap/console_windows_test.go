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
// console, as a terminal would, with the argument in consoleArgEnv, and print what reached that
// console.
const consoleHelperEnv, consoleArgEnv = "PULSEMAP_TEST_CONSOLE", "PULSEMAP_TEST_CONSOLE_ARG"

func init() {
	if exe := os.Getenv(consoleHelperEnv); exe != "" {
		consoleHelper(exe, os.Getenv(consoleArgEnv))
		os.Exit(0)
	}
}

// fromConsole runs the windowed exe with arg as a terminal would, and returns what the helper saw.
func fromConsole(t *testing.T, exe, arg string) string {
	t.Helper()
	// No standard handles are passed, and the console is the parent's. The helper runs in a
	// console of its own with no window (CREATE_NO_WINDOW), so nothing shows on screen.
	helper := exec.Command(os.Args[0])
	helper.Env = append(os.Environ(), consoleHelperEnv+"="+exe, consoleArgEnv+"="+arg)
	helper.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	out, err := helper.Output()
	if err != nil {
		t.Errorf("console helper: %v", err)
	}
	return string(out)
}

func buildWindowed(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "pulsemap.exe")
	build := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", exe, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the windowed exe: %v\n%s", err, out)
	}
	return exe
}

// The windowed build writes stderr to the console of the terminal that started it, and keeps a
// stderr that was redirected (D197(3), SPEC §8).
func TestErrorReachesParentConsole(t *testing.T) {
	exe := buildWindowed(t)
	const want = "flag provided but not defined: -nope"

	if out := fromConsole(t, exe, "--nope"); !strings.Contains(out, "exit 2\n") || !strings.Contains(out, want) {
		t.Errorf("from a console, saw:\n%s", out)
	}

	// Redirected: stderr goes where it was sent, not to a console.
	var stderr bytes.Buffer
	cmd := exec.Command(exe, "--nope")
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil || !strings.Contains(stderr.String(), want) {
		t.Errorf("redirected: %v, stderr %q", err, stderr.String())
	}
}

// --version prints the version on stdout and exits 0, from a terminal and redirected, without
// opening the window.
func TestVersion(t *testing.T) {
	exe := buildWindowed(t)
	if out := fromConsole(t, exe, "--version"); !strings.Contains(out, "exit 0\n") || !strings.Contains(out, "pulsemap dev") {
		t.Errorf("from a console, saw:\n%s", out)
	}
	out, err := exec.Command(exe, "--version").Output()
	if err != nil || string(out) != "pulsemap dev\n" {
		t.Errorf("redirected: %v, stdout %q", err, out)
	}
}

// -h and --help print the usage on stderr, where mistakes print it too, and exit 0; a mistake
// exits 2 (D335).
func TestHelp(t *testing.T) {
	exe := buildWindowed(t)
	const usage = "usage: pulsemap "
	if out := fromConsole(t, exe, "--help"); !strings.Contains(out, "exit 0\n") || !strings.Contains(out, usage) {
		t.Errorf("--help from a console, saw:\n%s", out)
	}
	for arg, want := range map[string]int{"-h": 0, "--help": 0, "--nope": 2} {
		var stderr bytes.Buffer
		cmd := exec.Command(exe, arg)
		cmd.Stderr = &stderr
		cmd.Run()
		if got := cmd.ProcessState.ExitCode(); got != want || !strings.Contains(stderr.String(), usage) {
			t.Errorf("%s: exit %d, want %d; stderr %q", arg, got, want, stderr.String())
		}
	}
}

// consoleHelper starts exe with arg and no standard handles, waits for it, and prints its exit
// code and the text of this process's console.
func consoleHelper(exe, arg string) {
	k32 := syscall.NewLazyDLL("kernel32.dll")
	readChars := k32.NewProc("ReadConsoleOutputCharacterW")
	_, h, err := syscall.StartProcess(exe, []string{exe, arg}, &syscall.ProcAttr{Files: []uintptr{0, 0, 0}})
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
