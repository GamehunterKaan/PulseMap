package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// holdOpen opens path sharing it with nobody, so another open of it fails with "being used by
// another process", as while a second PulseMap renames its own into place, until the returned func
// is called.
func holdOpen(t *testing.T, path string) func() {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { windows.CloseHandle(h) }
}

// acl runs icacls on path.
func acl(t *testing.T, path string, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", append([]string{path}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %q: %v\n%s", args, err, out)
	}
}

// An update.json that can't be read just now isn't "never asked": nothing is written over it, so
// the user's choice stays (#93). Everyone is denied reading it here, but not replacing it.
func TestUnreadableStateKept(t *testing.T) {
	_, n := fake(t, 200, `{"tag_name":"v1.1.0"}`)
	dir := t.TempDir()
	if err := SetChoice(dir, true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, fileName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const everyone = "*S-1-1-0"
	acl(t, path, "/deny", everyone+":(RD)")
	if err := Dismiss(dir, "1.1.0"); err == nil {
		t.Error("Dismiss reported no error")
	}
	if err := SetChoice(dir, false); err == nil {
		t.Error("SetChoice reported no error")
	}
	if _, newer, err := check(t, dir, "1.0.0"); newer || err == nil || n.Load() != 0 {
		t.Errorf("Check: %v, %v, %d requests", newer, err, n.Load())
	}
	acl(t, path, "/remove:d", everyone)
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Errorf("update.json is now %s (%v), was %s", after, err, before)
	}
}

// A file another PulseMap holds for a moment is read, and replaced, once it lets go (#93). The
// second hold allows reading but not replacing.
func TestBusyStateRetried(t *testing.T) {
	dir := t.TempDir()
	if err := SetChoice(dir, true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, fileName)
	time.AfterFunc(60*time.Millisecond, holdOpen(t, path))
	if err := Dismiss(dir, "1.1.0"); err != nil {
		t.Errorf("Dismiss while the file was held: %v", err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(60*time.Millisecond, func() { reader.Close() })
	if err := Dismiss(dir, "1.2.0"); err != nil {
		t.Errorf("Dismiss while the file was read: %v", err)
	}
	if s := Load(dir); !s.Asked || !s.On || s.Dismissed != "1.2.0" {
		t.Errorf("state %+v", s)
	}
}
