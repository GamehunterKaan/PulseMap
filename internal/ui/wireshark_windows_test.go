package ui

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Only an absolute path to an existing .exe is taken (#18, 7): not a relative path, a .cmd, a
// folder, or a relative %ProgramFiles% when the variable is empty.
func TestPickWireshark(t *testing.T) {
	dir := t.TempDir()
	write := func(rel string) string {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exe := write(`pf\Wireshark\Wireshark.exe`)
	cmd := write(`Wireshark.cmd`)
	os.MkdirAll(filepath.Join(dir, "folder.exe"), 0o755)
	t.Chdir(dir)
	write(`Wireshark\Wireshark.exe`) // under the working folder: what an empty %ProgramFiles% would find
	none := func(string) (string, error) { return "", errors.New("not on PATH") }
	for _, c := range []struct {
		name     string
		appPaths []string
		pf       string
		path     func(string) (string, error)
		want     string
	}{
		{"App Paths", []string{exe, ""}, "", none, exe},
		{"a relative App Paths value", []string{`pf\Wireshark\Wireshark.exe`}, "", none, ""},
		{"a .cmd in App Paths", []string{cmd}, "", none, ""},
		{"a folder", []string{filepath.Join(dir, "folder.exe")}, "", none, ""},
		{"%ProgramFiles%", nil, filepath.Join(dir, "pf"), none, exe},
		{"an empty %ProgramFiles%", nil, "", none, ""},
		{"a relative %ProgramFiles%", nil, ".", none, ""},
		{"PATH", nil, "", func(string) (string, error) { return exe, nil }, exe},
		{"a relative PATH entry", nil, "", func(string) (string, error) { return `Wireshark\Wireshark.exe`, nil }, ""},
	} {
		if got, _ := pickWireshark(c.appPaths, c.pf, c.path); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	t.Setenv("LOCALAPPDATA", "relative")
	if d := handoffDir(); d != "" {
		t.Errorf("a relative LOCALAPPDATA gives the hand-off folder %q", d)
	}
}
