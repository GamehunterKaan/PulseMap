package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// testAppEnv makes the test binary act as the app up to a crash of the kind it names.
const testAppEnv = "PULSEMAP_TEST_APP"

func TestMain(m *testing.M) {
	if p, ok := os.LookupEnv(monitorEnv); ok {
		// The test binary started as the crash monitor: the dialog becomes a file beside the log.
		showCrash = func(text string) { os.WriteFile(p+".dialog", []byte(text), 0o644) }
		monitor(os.Stdin, p)
		os.WriteFile(p+".monitor-done", nil, 0o644)
		return
	}
	if kind := os.Getenv(testAppEnv); kind != "" {
		fakeApp(kind)
		return
	}
	os.Exit(m.Run())
}

// fakeApp starts the log and the crash monitor as main does, then ends as kind says.
func fakeApp(kind string) {
	log.SetFlags(0) // as Gio's init does in the windowed build without a stderr
	watchCrashes(startLog())
	switch kind {
	case "panic": // on a goroutine the app didn't start from main, which recover can't reach
		go func() { panic("test crash") }()
		time.Sleep(time.Minute)
	case "fatal": // a fatal runtime error, which no recover catches
		var mu sync.Mutex
		mu.Unlock()
	case "exit":
		os.Exit(0)
	}
}

// A crash anywhere in the process is appended to this run's log and the dialog names the log; a
// clean exit shows nothing (D18, D160).
func TestCrashIsLoggedAndShown(t *testing.T) {
	for _, tc := range []struct{ kind, want string }{
		{"panic", "panic: test crash"},
		// The runtime writes a fatal error's first line, "fatal error: …", to stderr only, before
		// it counts as crashing (Go 1.27, lessons); the stack that follows names it.
		{"fatal", "sync.fatal("},
		{"exit", ""},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			tmp := t.TempDir()
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), testAppEnv+"="+tc.kind, "LOCALAPPDATA="+tmp, "XDG_CACHE_HOME="+tmp)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exit *exec.ExitError
			if tc.want == "" && err != nil || tc.want != "" && !errors.As(err, &exit) {
				t.Fatalf("app ended with %v; stderr:\n%s", err, stderr.String())
			}
			logs, _ := filepath.Glob(filepath.Join(tmp, "PulseMap", "logs", "pulsemap-*.log"))
			if len(logs) != 1 {
				t.Fatalf("logs %q; stderr:\n%s", logs, stderr.String())
			}
			deadline := time.Now().Add(20 * time.Second)
			for !exists(logs[0] + ".monitor-done") {
				if time.Now().After(deadline) {
					t.Fatal("the crash monitor didn't end")
				}
				time.Sleep(20 * time.Millisecond)
			}
			b, _ := os.ReadFile(logs[0])
			text := string(b)
			if !regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d pulsemap dev, `).MatchString(text) {
				t.Errorf("no startup line in the log:\n%s", text)
			}
			dialog, derr := os.ReadFile(logs[0] + ".dialog")
			if tc.want == "" {
				if derr == nil || strings.Contains(text, "crashed") {
					t.Errorf("a clean exit showed %q, logged:\n%s", dialog, text)
				}
				return
			}
			if !strings.Contains(text, "pulsemap: crashed:\n") || !strings.Contains(text, tc.want) || !strings.Contains(text, "goroutine ") {
				t.Errorf("the log lacks the crash %q:\n%s", tc.want, text)
			}
			if !strings.Contains(string(dialog), logs[0]) {
				t.Errorf("the dialog %q doesn't name the log %s", dialog, logs[0])
			}
		})
	}
}

// A window that fails, for example because Direct3D can't start, ends the app with a dialog naming
// the error and the log, not silently (#99).
func TestWindowFailureIsShown(t *testing.T) {
	var shown string
	was := showCrash
	showCrash = func(text string) { shown = text }
	defer func() { showCrash = was }()
	windowFailed(errors.New("no such adapter"), `C:\logs\run.log`)
	if !strings.Contains(shown, "no such adapter") || !strings.Contains(shown, `C:\logs\run.log`) {
		t.Errorf("shown: %q", shown)
	}
	windowFailed(errors.New("no such adapter"), "")
	if !strings.Contains(shown, "no such adapter") || !strings.Contains(shown, "No log could be written") {
		t.Errorf("shown without a log: %q", shown)
	}
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// Each run gets its own log; only the newest keepLogs stay, and a log another instance holds
// open doesn't stop the app (D160).
func TestOpenLogKeepsTheNewest(t *testing.T) {
	dir := t.TempDir()
	day := time.Date(2026, 12, 1, 9, 0, 0, 0, time.Local)
	var names []string
	for i := range 12 {
		f, err := openLog(dir, day.Add(time.Duration(i)*time.Hour), 100+i)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		names = append(names, filepath.Base(f.Name()))
	}
	held, err := os.Open(filepath.Join(dir, names[2])) // the oldest left, as another instance would
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	f, err := openLog(dir, day.Add(24*time.Hour), 999)
	if err != nil {
		t.Fatalf("a log held open stopped the next run: %v", err)
	}
	f.Close()
	left, _ := filepath.Glob(filepath.Join(dir, "pulsemap-*.log"))
	if len(left) > keepLogs+1 || !exists(f.Name()) || exists(filepath.Join(dir, names[0])) {
		t.Errorf("left %d logs: %q", len(left), left)
	}
	if want := "pulsemap-20261202-090000-999.log"; filepath.Base(f.Name()) != want {
		t.Errorf("name %s, want %s", filepath.Base(f.Name()), want)
	}
}

// Past its cap a log gets one line saying so and nothing more, and writes never fail.
func TestCappedWriter(t *testing.T) {
	var b bytes.Buffer
	c := &cappedWriter{w: &b, left: 11}
	for _, s := range []string{"12345\n", "1234\n", "next\n", "more\n"} {
		if n, err := c.Write([]byte(s)); n != len(s) || err != nil {
			t.Errorf("Write(%q) = %d, %v", s, n, err)
		}
	}
	want := fmt.Sprintf("12345\n1234\npulsemap: the log is full (%d MB); later lines go to stderr only\n", logFileCap>>20)
	if b.String() != want {
		t.Errorf("wrote %q, want %q", b.String(), want)
	}
}
