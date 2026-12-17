package ui

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLayoutRoundTrip(t *testing.T) {
	dir := t.TempDir()
	d := newDock()
	d.Move(PaneGraph, d.Root.B, ZoneRight)
	d.Close(PaneDetails)
	d.Root.Frac = 0.6
	w := windowState{Width: 1100, Height: 700, Maximized: true}
	if err := writeAtomic(dir, layoutName, layoutData(d, w)); err != nil {
		t.Fatal(err)
	}
	got, gw := loadLayout(dir)
	if str(got.Root) != str(d.Root) || got.Root.Frac != 0.6 || gw != w {
		t.Fatalf("got %s %v\nwant %s %v", str(got.Root), gw, str(d.Root), w)
	}
	if got.Open(PaneDetails) {
		t.Fatal("a closed pane came back")
	}
}

func TestLayoutMissingOrBad(t *testing.T) {
	dir := t.TempDir()
	if d, w := loadLayout(dir); str(d.Root) != defaultStr || w != (windowState{}) {
		t.Fatal("missing file should give the default")
	}
	for _, bad := range []string{`{`, `{"version": 2, "dock": {"tabs": ["graph"]}}`, `[]`} {
		path := filepath.Join(dir, layoutName)
		os.WriteFile(path, []byte(bad), 0o600)
		if d, _ := loadLayout(dir); str(d.Root) != defaultStr {
			t.Errorf("%s: got %s", bad, str(d.Root))
		}
		if b, err := os.ReadFile(path + ".bad"); err != nil || string(b) != bad {
			t.Errorf("%s: not kept beside as .bad (%v)", bad, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s: bad file still in place", bad)
		}
	}
}

// A hand-edited or older file: unknown kinds and repeats dropped, a split missing a side
// collapsed, fractions clamped, and kinds the file never mentions placed by default.
func TestLayoutSanitized(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, layoutName), []byte(`{"version": 1,
		"dock": {"split": "columns", "frac": 7,
			"a": {"tabs": ["graph", "radar", "graph", "timeline"], "active": 9},
			"b": {"split": "rows", "a": {"tabs": []}, "b": {"tabs": ["flows"]}}},
		"closed": ["matrix"],
		"window": {"width": 5, "height": 5}}`), 0o600)
	d, w := loadLayout(dir)
	// Lanes joins the Graph, its default stack-mate; Details, with none open, takes its own
	// column on the right (D121), and Findings goes above it (D198).
	if got := str(d.Root); got != "columns(columns([graph timeline lanes*] | [flows*]) | rows([findings*] / [details*]))" {
		t.Fatal(got)
	}
	if d.Root.A.Frac != maxFrac || d.Open(PaneMatrix) || w.Width != 0 {
		t.Fatalf("frac %v matrix %v window %v", d.Root.Frac, d.Open(PaneMatrix), w)
	}
	deep := strings.Repeat(`{"split":"rows","a":{"tabs":["graph"]},"b":`, 40) + `{"tabs":["timeline"]}` + strings.Repeat("}", 40)
	os.WriteFile(filepath.Join(dir, layoutName), []byte(`{"version":1,"dock":`+deep+`}`), 0o600)
	if d, _ := loadLayout(dir); !d.Open(PaneTimeline) || !d.Open(PaneGraph) {
		t.Fatal(str(d.Root))
	}
}

// The layout is written once it has been unchanged for a moment, and at exit.
func TestLayoutSaved(t *testing.T) {
	dir := t.TempDir()
	v := NewView(NewTheme(DarkPalette))
	v.UseConfigDir(dir)
	now := time.Unix(0, 0)
	v.dock.Close(PaneLanes)
	// A change asks for a frame when it will have settled, so it is written even if nothing
	// else draws one.
	wake := v.prefs.tick(now, v.dock)
	if !wake.Equal(now.Add(settleTime)) {
		t.Fatalf("wake at %v", wake)
	}
	if v.prefs.tick(wake, v.dock); !v.prefs.tick(wake, v.dock).IsZero() {
		t.Fatal("still waiting after the settled write")
	}
	v.dock.Close(PaneFlows) // changed again, not yet settled
	v.prefs.tick(now.Add(300*time.Millisecond), v.dock)
	v.prefs.flush(v.dock)
	d, _ := loadLayout(dir)
	if d.Open(PaneLanes) || d.Open(PaneFlows) {
		t.Fatal(str(d.Root))
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("left behind: %v", entries)
	}
}

func TestSettings(t *testing.T) {
	dir := t.TempDir()
	if s := loadSettings(dir); s.Theme != "follow" {
		t.Fatal(s)
	}
	p := prefs{dir: dir, settings: settingsFile{Version: 1, Theme: "light"}}
	p.saveSettings()
	if s := loadSettings(dir); s.Theme != "light" {
		t.Fatal(s)
	}
	os.WriteFile(filepath.Join(dir, settingsName), []byte(`{"version":1,"theme":"purple","lanesScale":"cubic"}`), 0o600)
	if s := loadSettings(dir); s.Theme != "follow" || s.LanesScale != "linear" {
		t.Fatal(s)
	}
	// Lanes' scale (D126(4)): saved at once, an older file without it reads linear.
	lv := NewView(NewTheme(DarkPalette))
	lv.UseConfigDir(dir)
	lv.setLanesScale("log")
	if s := loadSettings(dir); s.LanesScale != "log" {
		t.Fatal(s)
	}
	os.WriteFile(filepath.Join(dir, settingsName), []byte(`{"version":1,"theme":"dark"}`), 0o600)
	if s := loadSettings(dir); s.LanesScale != "linear" || s.Theme != "dark" {
		t.Fatal(s)
	}
	// Reset layout leaves settings alone: it touches only the dock.
	v := NewView(NewTheme(DarkPalette))
	v.UseConfigDir(dir)
	v.prefs.settings.Theme = "dark"
	v.prefs.saveSettings()
	v.dock.Reset()
	v.prefs.flush(v.dock)
	if s := loadSettings(dir); s.Theme != "dark" {
		t.Fatal(s)
	}
}

// The findings settings (S2) are read leniently: an entry that can't be read is left out, never
// the file, so the theme survives; the rest is normalized; what is saved reads back the same.
func TestFindingsSettingsFile(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, settingsName), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"version": 1, "theme": "dark", "findings": 7}`)
	if s := loadSettings(dir); s.Theme != "dark" || s.Findings.Off != nil || s.Findings.Thresholds != nil || s.Findings.Watch != nil {
		t.Fatalf(`"findings": 7 gave theme %q, findings %+v`, s.Theme, s.Findings)
	}
	write(`{"version": 1, "theme": "light", "findings": {
		"off": ["no.such.kind", "scan.port", 3],
		"thresholds": {"scan.port": {"ports": "many", "seconds": 99999, "nope": 1}, "scan.sweep": 5},
		"watch": [{"name": "telnet", "filter": "tcp port 23", "grade": "high"}, 5, {"name": "x", "filter": "udp", "grade": "loud"}]}}`)
	s := loadSettings(dir)
	f := s.Findings
	if s.Theme != "light" || !slices.Equal(f.Off, []string{"scan.port"}) || len(f.Thresholds) != 1 ||
		len(f.Thresholds["scan.port"]) != 1 || f.Thresholds["scan.port"]["seconds"] != 3600 ||
		len(f.Watch) != 2 || f.Watch[0].Name != "telnet" || f.Watch[1].Grade != "medium" {
		t.Fatalf("read %+v, theme %q", f, s.Theme)
	}
	if _, err := os.Stat(filepath.Join(dir, settingsName+".bad")); err == nil {
		t.Fatal("a bad findings entry moved the whole file aside")
	}
	p := prefs{dir: dir, settings: s}
	p.saveSettings()
	if back := loadSettings(dir); !reflect.DeepEqual(back, s) {
		t.Fatalf("saved %+v, read back %+v", s, back)
	}
	p.settings.Findings = findingsSettings{}
	p.saveSettings()
	if b, _ := os.ReadFile(filepath.Join(dir, settingsName)); strings.Contains(string(b), "findings") {
		t.Fatalf("no overrides still wrote findings:\n%s", b)
	}
}
