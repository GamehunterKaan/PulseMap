package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// entries counts the index cache's entry folders.
func entries(t *testing.T, dir string) int {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range es {
		if e.IsDir() {
			n++
		}
	}
	return n
}

// A capture opened once opens through its cached index the next time: indexed at once (#11).
func TestOpenThroughCache(t *testing.T) {
	dir := t.TempDir()
	v := NewView(NewTheme(DarkPalette))
	v.UseCacheDir(dir)
	if err := v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	v.capture.Wait()
	want := v.capture.Stats()
	v.Close()
	if entries(t, dir) != 1 {
		t.Fatalf("%d cache entries after indexing, want 1", entries(t, dir))
	}

	v = NewView(NewTheme(DarkPalette))
	v.UseCacheDir(dir)
	t.Cleanup(v.Close)
	if err := v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	if !v.capture.Progress().Done {
		t.Fatal("reopening didn't use the cached index")
	}
	if got := v.capture.Stats(); got != want {
		t.Fatalf("cached stats %+v, want %+v", got, want)
	}
	if s, role := v.status(); strings.Contains(s, "index cache") || role != roleMuted {
		t.Fatalf("status %q", s)
	}
}

// "Clear index cache" empties the cache off the frame, keeping the entry in use.
func TestClearIndexCache(t *testing.T) {
	dir := t.TempDir()
	v := NewView(NewTheme(DarkPalette))
	v.UseCacheDir(dir)
	t.Cleanup(v.Close)
	for _, p := range []string{"../../testdata/flows.pcapng", "../../testdata/small.pcap"} {
		if err := v.Open(p); err != nil {
			t.Fatal(err)
		}
		v.capture.Wait()
	}
	if entries(t, dir) != 2 {
		t.Fatalf("%d cache entries, want 2", entries(t, dir))
	}
	run := func(title string) {
		for _, c := range v.commands {
			if c.title == title && c.available() {
				c.run()
				return
			}
		}
		t.Fatalf("no available command %q", title)
	}
	v.closing.Wait() // the first capture closes off the frame (#82); until then its entry is in use
	run("Clear index cache")
	if err := <-v.cleared; err != nil {
		t.Fatal(err)
	}
	v.clearing = false
	if entries(t, dir) != 1 {
		t.Fatalf("%d cache entries after clearing, want the one in use", entries(t, dir))
	}
	v.cleared <- nil
	v.receive()
	if s, _ := v.status(); !strings.HasSuffix(s, " · index cache cleared") {
		t.Fatalf("status %q", s)
	}
}

// A cache folder that can't be created, or that goes away, leaves captures opening uncached,
// and the bar says so.
func TestOpenUncachedWhenCacheFails(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(t.TempDir(), "gone")
	for name, setup := range map[string]func(v *View){
		"not creatable": func(v *View) { v.UseCacheDir(filepath.Join(file, "index")) },
		"removed":       func(v *View) { v.UseCacheDir(gone); os.RemoveAll(gone) },
		"no folder":     func(v *View) { v.UseCacheDir("") },
	} {
		v := NewView(NewTheme(DarkPalette))
		setup(v)
		if err := v.Open("../../testdata/small.pcap"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		v.capture.Wait()
		s, role := v.status()
		if !strings.Contains(s, "small.pcap · 490 packets") || !strings.Contains(s, "opened without the index cache") || role != roleWarning {
			t.Errorf("%s: status %q, role %v", name, s, role)
		}
		v.Close()
	}
	// A capture that can't be opened at all says why, not that the cache failed.
	v := NewView(NewTheme(DarkPalette))
	v.UseCacheDir(t.TempDir())
	if err := v.Open(file); err == nil || strings.Contains(v.message, "cache") {
		t.Fatalf("err %v, message %q", err, v.message)
	}
}

// With no usable temp folder an uncached capture's index stays in memory, and the bar says so
// (D152, confirmed in D205).
func TestIndexInMemoryNote(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "no such folder")
	for _, e := range []string{"TMP", "TEMP", "TMPDIR"} {
		t.Setenv(e, gone)
	}
	v := NewView(NewTheme(DarkPalette))
	t.Cleanup(v.Close)
	if err := v.Open("../../testdata/small.pcap"); err != nil {
		t.Fatal(err)
	}
	v.capture.Wait()
	if s, role := v.status(); !strings.Contains(s, " · index kept in memory: ") || role != roleWarning {
		t.Fatalf("status %q, role %v", s, role)
	}
}
