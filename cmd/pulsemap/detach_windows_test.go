package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// terminalEnv, set to a windowed build's path, makes the test binary stand in for the shell of a
// terminal: it starts that exe as a shell does, writes its process ID to the file in
// terminalPidEnv, and stays.
const terminalEnv, terminalPidEnv = "PULSEMAP_TEST_TERMINAL", "PULSEMAP_TEST_TERMINAL_PID"

func init() {
	exe := os.Getenv(terminalEnv)
	if exe == "" {
		return
	}
	// A shell takes Ctrl+C from its terminal, and so do its children, which inherit that; the test's
	// own parent may have turned it off (a new process group does).
	setCtrlHandler := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
	setCtrlHandler.Call(0, 0)
	pid, _, err := syscall.StartProcess(exe, []string{exe, "--filter", "nonsense", os.Getenv("PULSEMAP_TEST_CAPTURE")}, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 0, 0}})
	if err != nil {
		os.Exit(3)
	}
	setCtrlHandler.Call(0, 1) // the stand-in itself survives it, as a shell does
	os.WriteFile(os.Getenv(terminalPidEnv), []byte(strconv.Itoa(pid)), 0o644)
	time.Sleep(time.Hour)
}

// terminal is a pseudoconsole, as Windows Terminal has, with the stand-in shell in it.
type terminal struct {
	con   windows.Handle
	keys  *os.File // what the user types
	mu    sync.Mutex
	shown strings.Builder
	close func() // closes the terminal, once
}

func (c *terminal) text() string { c.mu.Lock(); defer c.mu.Unlock(); return c.shown.String() }

// openTerminal runs the stand-in shell in a new terminal with env added to the environment, on a desktop of its own so that the app's
// window never shows; everything started ends with the test.
func openTerminal(t *testing.T, env []string) *terminal {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	desktop, err := windows.UTF16PtrFromString(fmt.Sprintf("pulsemap-test-%d", os.Getpid()))
	must(err)
	user32 := windows.NewLazySystemDLL("user32.dll")
	const genericAll = 0x10000000
	hdesk, _, err := user32.NewProc("CreateDesktopW").Call(uintptr(unsafe.Pointer(desktop)), 0, 0, 0, genericAll, 0)
	if hdesk == 0 {
		t.Fatal(err)
	}
	t.Cleanup(func() { user32.NewProc("CloseDesktop").Call(hdesk) })

	job, err := windows.CreateJobObject(nil, nil)
	must(err)
	t.Cleanup(func() { windows.TerminateJobObject(job, 1); windows.CloseHandle(job) })

	keysR, keysW, err := os.Pipe()
	must(err)
	outR, outW, err := os.Pipe()
	must(err)
	c := &terminal{keys: keysW}
	must(windows.CreatePseudoConsole(windows.Coord{X: 120, Y: 50}, windows.Handle(keysR.Fd()), windows.Handle(outW.Fd()), 0, &c.con))
	keysR.Close()
	outW.Close()
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := outR.Read(b)
			c.mu.Lock()
			c.shown.Write(b[:n])
			c.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	c.close = sync.OnceFunc(func() { windows.ClosePseudoConsole(c.con); keysW.Close() })
	t.Cleanup(c.close)

	attrs, err := windows.NewProcThreadAttributeList(1)
	must(err)
	defer attrs.Delete()
	// The attribute's value is the handle itself, not a pointer to it.
	must(attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&c.con)), unsafe.Sizeof(c.con)))
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktop
	si.Flags = windows.STARTF_USESTDHANDLES // none: this process's own are not the terminal's
	cmd, err := windows.UTF16PtrFromString(windows.EscapeArg(os.Args[0]))
	must(err)
	block := []uint16{}
	add := func(e string) {
		u, err := windows.UTF16FromString(e)
		must(err)
		block = append(block, u...)
	}
	for _, e := range env {
		add(e)
	}
	for _, e := range os.Environ() { // but for the names env sets: the first of two would win
		name, _, _ := strings.Cut(e, "=")
		if !slices.ContainsFunc(env, func(s string) bool { n, _, _ := strings.Cut(s, "="); return strings.EqualFold(n, name) }) {
			add(e)
		}
	}
	block = append(block, 0)
	var pi windows.ProcessInformation
	const flags = windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED
	must(windows.CreateProcess(nil, cmd, nil, nil, false, flags, &block[0], nil, &si.StartupInfo, &pi))
	must(windows.AssignProcessToJobObject(job, pi.Process))
	windows.ResumeThread(pi.Thread)
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return c
}

// enumWindow lists each window's process and class in seenWindows; Go allows few callbacks, so one
// serves every call.
var (
	seenWindows []string
	enumWindow  = sync.OnceValue(func() uintptr {
		return syscall.NewCallback(func(w windows.HWND, _ uintptr) uintptr {
			var pid uint32
			class := make([]uint16, 64)
			windows.GetWindowThreadProcessId(w, &pid)
			windows.GetClassName(w, &class[0], int32(len(class)))
			seenWindows = append(seenWindows, fmt.Sprint(pid, " ", windows.UTF16ToString(class)))
			return 1
		})
	})
)

// hasWindow says whether the process has a Gio window on the test's desktop: main opens it only
// after its start-up messages. (Windows counts a console's window as an attached process's.)
func hasWindow(t *testing.T, pid uint32) bool {
	name, _ := windows.UTF16PtrFromString(fmt.Sprintf("pulsemap-test-%d", os.Getpid()))
	user32 := windows.NewLazySystemDLL("user32.dll")
	const readObjects = 0x1
	h, _, err := user32.NewProc("OpenDesktopW").Call(uintptr(unsafe.Pointer(name)), 0, 0, readObjects)
	if h == 0 {
		t.Fatal(err)
	}
	defer user32.NewProc("CloseDesktop").Call(h)
	seenWindows = nil
	user32.NewProc("EnumDesktopWindows").Call(h, enumWindow(), 0)
	return slices.Contains(seenWindows, fmt.Sprint(pid, " pulsemap.exe")) // Gio's class: the exe's name
}

// Once PulseMap's window is up, neither Ctrl+C in the terminal that started it nor closing that
// terminal ends it; its start-up messages did reach the terminal (#92).
func TestTerminalCannotEndTheApp(t *testing.T) {
	exe := buildWindowed(t)
	exec.Command(exe, "--version").Run() // a new exe's first start can wait a minute for the virus scanner
	capture, err := filepath.Abs("../../testdata/small.pcap")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		do   func(*terminal)
	}{
		{"ctrl+c", func(c *terminal) { c.keys.Write([]byte{3}) }},
		{"close", func(c *terminal) { c.close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pidFile := filepath.Join(dir, "pid")
			c := openTerminal(t, []string{terminalEnv + "=" + exe, terminalPidEnv + "=" + pidFile, "PULSEMAP_TEST_CAPTURE=" + capture,
				"APPDATA=" + dir, "LOCALAPPDATA=" + dir})
			var pid int
			for deadline := time.Now().Add(2 * time.Minute); pid == 0 || !hasWindow(t, uint32(pid)); time.Sleep(50 * time.Millisecond) {
				b, _ := os.ReadFile(pidFile)
				pid, _ = strconv.Atoi(string(b))
				if time.Now().After(deadline) {
					t.Fatalf("no window (pid %d) among %q; the terminal shows:\n%s", pid, seenWindows, c.text())
				}
			}
			app, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(app)
			if s := c.text(); !strings.Contains(s, "pulsemap: --filter:") {
				t.Errorf("the bad filter isn't in the terminal:\n%s", s)
			}
			tc.do(c)
			if ev, err := windows.WaitForSingleObject(app, 3000); err != nil || ev != uint32(windows.WAIT_TIMEOUT) {
				var code uint32
				windows.GetExitCodeProcess(app, &code)
				t.Errorf("PulseMap ended with %#x (%v)", code, err)
			}
			logs, _ := filepath.Glob(filepath.Join(dir, "PulseMap", "logs", "pulsemap-*.log"))
			if len(logs) != 1 {
				t.Fatalf("logs %q; the terminal shows:\n%s", logs, c.text())
			}
			if b, _ := os.ReadFile(logs[0]); !strings.Contains(string(b), "pulsemap: --filter:") {
				t.Errorf("the log lacks the bad filter:\n%s", b)
			}
		})
	}
}
