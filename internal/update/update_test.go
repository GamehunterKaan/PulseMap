package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fake points the package at a test server answering with status and body, and at a clock the
// test moves; it returns the clock and the number of requests made.
func fake(t *testing.T, status int, body string) (*time.Time, *atomic.Int32) {
	t.Helper()
	noProxy(t)
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if ua := r.Header.Get("User-Agent"); ua != "PulseMap" {
			t.Errorf("User-Agent %q", ua)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	clock := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	oldURL, oldNow := apiURL, now
	apiURL, now = srv.URL+"/repos/GamehunterKaan/PulseMap/releases/latest", func() time.Time { return clock }
	t.Cleanup(func() { apiURL, now = oldURL, oldNow })
	return &clock, &n
}

func check(t *testing.T, dir, version string) (Release, bool, error) {
	t.Helper()
	return Check(context.Background(), dir, version)
}

// Off, never asked, or never answered: no request is ever made (D19).
func TestOffNeverAsks(t *testing.T) {
	_, n := fake(t, 200, `{"tag_name":"v9.0.0"}`)
	dir := t.TempDir()
	if _, newer, err := check(t, dir, "1.0.0"); newer || err != nil {
		t.Errorf("never asked: %v, %v", newer, err)
	}
	if err := SetChoice(dir, false); err != nil {
		t.Fatal(err)
	}
	if _, newer, err := check(t, dir, "1.0.0"); newer || err != nil {
		t.Errorf("off: %v, %v", newer, err)
	}
	if s := Load(dir); !s.Asked || s.On || n.Load() != 0 {
		t.Errorf("state %+v, %d requests", s, n.Load())
	}
}

// At most one request in 24 hours; meanwhile the stored answer stands; a clock gone backwards
// asks again rather than never.
func TestOnceADay(t *testing.T) {
	clock, n := fake(t, 200, `{"tag_name":"v1.1.0","html_url":"https://evil.example/"}`)
	dir := t.TempDir()
	SetChoice(dir, true)
	want := Release{Version: "1.1.0", URL: "https://github.com/GamehunterKaan/PulseMap/releases/tag/v1.1.0"}
	for i, step := range []struct {
		after    time.Duration
		requests int32
	}{{0, 1}, {time.Hour, 1}, {22 * time.Hour, 1}, {time.Hour, 2}, {-72 * time.Hour, 3}} { // the steps add up
		*clock = clock.Add(step.after)
		rel, newer, err := check(t, dir, "1.0.0")
		if rel != want || !newer || err != nil || n.Load() != step.requests {
			t.Errorf("step %d: %+v, %v, %v, %d requests", i, rel, newer, err, n.Load())
		}
	}
	if s := Load(dir); s.Latest != "v1.1.0" || !s.LastCheck.Equal(*clock) {
		t.Errorf("state %+v", s)
	}
}

// A failure is stamped before it happens, so it isn't retried that day, and is returned for the
// log; a 404 (no release yet) is one.
func TestFailureIsStamped(t *testing.T) {
	_, n := fake(t, 404, `{"message":"Not Found"}`)
	dir := t.TempDir()
	SetChoice(dir, true)
	if _, newer, err := check(t, dir, "1.0.0"); newer || err == nil {
		t.Errorf("404: %v, %v", newer, err)
	}
	if _, _, err := check(t, dir, "1.0.0"); err != nil || n.Load() != 1 {
		t.Errorf("retried: %v, %d requests", err, n.Load())
	}
}

// Only a newer release is offered: a release is newer than its own prerelease.
func TestOnlyNewer(t *testing.T) {
	for _, tc := range []struct {
		tag, version string
		newer        bool
	}{
		{"v1.0.0", "1.0.0", false},
		{"v1.0.0", "1.0.0-rc.1", true},
		{"1.0.1", "1.0.0", true},
		{"v1.0.0", "1.1.0", false},
		{"v2.0.0", "1.9.9", true},
		{"v1.10.0", "1.9.0", true},
	} {
		fake(t, 200, `{"tag_name":"`+tc.tag+`"}`)
		dir := t.TempDir()
		SetChoice(dir, true)
		if _, newer, err := check(t, dir, tc.version); newer != tc.newer || err != nil {
			t.Errorf("%s against %s: %v, %v", tc.tag, tc.version, newer, err)
		}
	}
}

// A development build, or a version that doesn't parse, never asks.
func TestDevNeverAsks(t *testing.T) {
	_, n := fake(t, 200, `{"tag_name":"v9.0.0"}`)
	for _, v := range []string{"dev", "", "0.0.0-dev.e501907", "1.0", "1.0.0-", "1.0.0 ", "(devel)"} {
		dir := t.TempDir()
		SetChoice(dir, true)
		if _, newer, err := check(t, dir, v); newer || err != nil {
			t.Errorf("%q: %v, %v", v, newer, err)
		}
	}
	if n.Load() != 0 {
		t.Errorf("%d requests", n.Load())
	}
}

// A tag that isn't a plain release version is refused and not stored.
func TestOddTagsRefused(t *testing.T) {
	for _, body := range []string{
		`{"tag_name":"v1.2.3-rc.1"}`,
		`{"tag_name":"v1.2.3/../../x"}`,
		`{"tag_name":"1.2.3\"; calc"}`,
		`{"tag_name":"v1234567890.0.0"}`,
		`{}`,
		`not json`,
		`{"tag_name":"v1.2.3","pad":"` + strings.Repeat("x", bodyCap) + `"}`,
	} {
		fake(t, 200, body)
		dir := t.TempDir()
		SetChoice(dir, true)
		if _, newer, err := check(t, dir, "1.0.0"); newer || err == nil || Load(dir).Latest != "" {
			t.Errorf("%.40s: %v, %v, latest %q", body, newer, err, Load(dir).Latest)
		}
	}
}

// A redirect that leaves the API's host is refused, and the other host never hears from us.
func TestRedirectRefused(t *testing.T) {
	var other atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
		w.Write([]byte(`{"tag_name":"v9.0.0"}`))
	}))
	defer elsewhere.Close()
	_, n := fake(t, 0, "")
	redirect := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusFound))
	defer redirect.Close()
	apiURL = redirect.URL + "/latest"
	dir := t.TempDir()
	SetChoice(dir, true)
	if _, newer, err := check(t, dir, "1.0.0"); newer || err == nil || other.Load() != 0 || n.Load() != 0 {
		t.Errorf("%v, %v, other host asked %d times", newer, err, other.Load())
	}
}

// The user turning the check off while a request is out isn't undone by the check's answer.
func TestChoiceDuringCheckKept(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := SetChoice(dir, false); err != nil {
			t.Error(err)
		}
		w.Write([]byte(`{"tag_name":"v1.1.0"}`))
	}))
	defer srv.Close()
	fake(t, 0, "")
	apiURL = srv.URL
	SetChoice(dir, true)
	if rel, newer, err := check(t, dir, "1.0.0"); newer || err != nil {
		t.Errorf("turned off meanwhile, yet it answered %+v, %v, %v", rel, newer, err)
	}
	if s := Load(dir); s.On || s.Latest != "v1.1.0" {
		t.Errorf("state %+v", s)
	}
}

// Nor does a failed request's fallback, the last answer seen, tell a user who turned it off.
func TestChoiceDuringFailedCheckKept(t *testing.T) {
	clock, _ := fake(t, 200, `{"tag_name":"v1.1.0"}`)
	dir := t.TempDir()
	SetChoice(dir, true)
	if _, newer, err := check(t, dir, "1.0.0"); !newer || err != nil {
		t.Fatalf("first check: %v, %v", newer, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := SetChoice(dir, false); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	apiURL = srv.URL
	*clock = clock.Add(25 * time.Hour)
	if rel, newer, err := check(t, dir, "1.0.0"); newer || err == nil {
		t.Errorf("turned off meanwhile, yet it answered %+v, %v, %v", rel, newer, err)
	}
}

// A dismissed notice stays hidden until a newer release appears (D210(3)); the choice is kept.
func TestDismissed(t *testing.T) {
	clock, _ := fake(t, 200, `{"tag_name":"v1.1.0"}`)
	dir := t.TempDir()
	SetChoice(dir, true)
	rel, newer, _ := check(t, dir, "1.0.0")
	if !newer {
		t.Fatal("v1.1.0 not offered")
	}
	for _, bad := range []string{"", "1.1", "v1.1.0-rc.1", "1.1.0; x"} {
		if err := Dismiss(dir, bad); err == nil {
			t.Errorf("Dismiss(%q) accepted", bad)
		}
	}
	if err := Dismiss(dir, rel.Version); err != nil {
		t.Fatal(err)
	}
	if s := Load(dir); s.Dismissed != "1.1.0" || !s.Asked || !s.On {
		t.Errorf("state %+v", s)
	}
	if _, newer, _ := check(t, dir, "1.0.0"); newer {
		t.Error("dismissed v1.1.0 offered again the same day")
	}
	*clock = clock.Add(25 * time.Hour) // asks GitHub again, which still says v1.1.0
	if _, newer, _ := check(t, dir, "1.0.0"); newer {
		t.Error("dismissed v1.1.0 offered again the next day")
	}
	fake(t, 200, `{"tag_name":"v1.2.0"}`) // a fresh clock: LastCheck is in its future, so it asks
	if rel, newer, _ := check(t, dir, "1.0.0"); !newer || rel.Version != "1.2.0" {
		t.Errorf("v1.2.0 after dismissing v1.1.0: %+v, %v", rel, newer)
	}
}

// A missing, damaged or other-version file reads as never asked, off; a saved one reads back.
func TestStateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileName)
	for _, b := range []string{"", "{", `{"version":2,"asked":true,"on":true}`, `{"version":1,"on":true,"latest":"v1.0.0; x"}`} {
		os.WriteFile(path, []byte(b), 0o644)
		if s := Load(dir); s.Asked || s.On && b != `{"version":1,"on":true,"latest":"v1.0.0; x"}` || s.Latest != "" {
			t.Errorf("%q read as %+v", b, s)
		}
	}
	os.WriteFile(path, []byte(`{"version":1,"asked":true,"dismissed":"1.0.0; x"}`), 0o644)
	if s := Load(dir); !s.Asked || s.Dismissed != "" {
		t.Errorf("a damaged dismissed version read as %+v", s)
	}
	os.Remove(path)
	if s := Load(dir); s != (State{}) {
		t.Errorf("missing file read as %+v", s)
	}
	SetChoice(dir, true)
	if s := Load(dir); !s.Asked || !s.On {
		t.Errorf("saved, read back %+v", s)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %q", left)
	}
}

var tagShape = regexp.MustCompile(`^v?\d{1,9}\.\d{1,9}\.\d{1,9}$`)

// Whatever GitHub sends as tag_name, only a plain version is accepted.
func FuzzParseTag(f *testing.F) {
	for _, s := range []string{"v1.0.0", "1.2.3", "v1.0.0-rc.1", "v01.2.3", "", "v", "1..2", "v1.2.3.4"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := parseTag(s)
		if ok != tagShape.MatchString(s) {
			t.Fatalf("%q: accepted %v", s, ok)
		}
		if ok {
			if w, ok := parseTag(v.String()); !ok || w != v {
				t.Fatalf("%q: %v doesn't read back", s, v)
			}
		}
	})
}
