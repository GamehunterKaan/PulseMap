package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"
)

// version is the release's version, set at build time with -ldflags "-X main.version=…".
var version = "dev"

const (
	keepLogs   = 10       // log files kept: this run's and the nine before it (D160)
	logFileCap = 10 << 20 // bytes one run may write; later lines are dropped, a crash still lands
)

// LogDir is %LOCALAPPDATA%\PulseMap\logs (SPEC §9, D18).
func LogDir() (string, error) {
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "PulseMap", "logs"), nil
}

// openLog starts this run's log in dir, pulsemap-<local time>-<pid>.log, after deleting all but
// the newest keepLogs-1 logs there. Every run has its own file, so two instances never share one
// and nothing is renamed; a log another instance still holds open simply isn't deleted (D160).
func openLog(dir string, now time.Time, pid int) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "pulsemap-*.log"))
	slices.Sort(old) // the names sort by time
	for len(old) > keepLogs-1 {
		os.Remove(old[0])
		old = old[1:]
	}
	name := fmt.Sprintf("pulsemap-%s-%d.log", now.Format("20060102-150405"), pid)
	return os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
}

// cappedWriter writes to w until n bytes are left, then one line saying so, then nothing. It never
// returns an error, so an io.MultiWriter after it still gets every line.
type cappedWriter struct {
	mu   sync.Mutex
	w    io.Writer
	left int64
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case int64(len(p)) <= c.left:
		c.w.Write(p)
		c.left -= int64(len(p))
	case c.left >= 0:
		fmt.Fprintf(c.w, "pulsemap: the log is full (%d MB); later lines go to stderr only\n", logFileCap>>20)
		c.left = -1
	}
	return len(p), nil
}

// runLog is this run's log file, capped: nowhere until startLog has opened one.
var runLog = io.Discard

// startLog sends the standard logger, which the whole app uses, to this run's log file as well as
// stderr, and logs what is running. It returns the file's path, or "" if no log could be started:
// then the app runs on and logs to stderr only.
func startLog() string {
	path := ""
	dir, err := LogDir()
	var f *os.File
	if err == nil {
		f, err = openLog(dir, time.Now(), os.Getpid())
	}
	if err != nil {
		log.Printf("pulsemap: no log file, logging to stderr only: %v", err)
	} else {
		path = f.Name()
		log.SetFlags(log.LstdFlags) // Gio's init drops the time when the windowed build has no stderr
		runLog = &cappedWriter{w: f, left: logFileCap}
		log.SetOutput(io.MultiWriter(runLog, os.Stderr))
	}
	log.Printf("pulsemap %s, %s/%s, %s, pid %d", version, runtime.GOOS, runtime.GOARCH, runtime.Version(), os.Getpid())
	return path
}
