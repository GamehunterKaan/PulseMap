package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// The layout and the settings are two versioned JSON files in %APPDATA%\PulseMap (D68), so
// "Reset layout" never touches settings and one damaged file never loses the other.

const (
	layoutName   = "layout.json"
	settingsName = "settings.json"
	prefsVersion = 1
	maxDockDepth = 16 // deeper trees in a file are refused: six panes never need more
)

// layoutFile is layout.json.
type layoutFile struct {
	Version int         `json:"version"`
	Dock    *dockNode   `json:"dock"`   // null when every pane is closed
	Closed  []PaneKind  `json:"closed"` // closed on purpose; a kind in neither list is new and placed
	Window  windowState `json:"window"`
}

// windowState is the window's size in dp and whether it is maximised. Gio gives no window
// position, so it isn't kept (D68).
type windowState struct {
	Width     float32 `json:"width"`
	Height    float32 `json:"height"`
	Maximized bool    `json:"maximized"`
}

// settingsFile is settings.json.
type settingsFile struct {
	Version    int    `json:"version"`
	Theme      string `json:"theme"`      // "follow" (Windows), "dark" or "light" (D73)
	LanesScale string `json:"lanesScale"` // "linear", "lane" or "log" (D126(4))
}

func defaultSettings() settingsFile {
	return settingsFile{Version: prefsVersion, Theme: "follow", LanesScale: "linear"}
}

// lanesScale reads an unknown or missing Lanes scale as linear.
func lanesScale(s string) string {
	if s == "lane" || s == "log" {
		return s
	}
	return "linear"
}

// ConfigDir is where the layout and settings live: %APPDATA%\PulseMap (SPEC §9).
func ConfigDir() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "PulseMap"), nil
}

// readPrefs reads dir/name into v. A missing file is not a problem. A file that can't be read
// or has another version is moved aside to name.bad, logged once, and v keeps its defaults.
func readPrefs(dir, name string, v any, version func() int) {
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(b))
		err = dec.Decode(v)
		if err == nil && version() != prefsVersion {
			err = fmt.Errorf("version %d, want %d", version(), prefsVersion)
		}
	}
	if err != nil {
		log.Printf("pulsemap: %s can't be used (%v); using the default, the file is kept as %s.bad", path, err, name)
		_ = os.Rename(path, path+".bad")
	}
}

// loadLayout reads layout.json from dir: the default layout if it is missing or bad. Every pane
// kind the file doesn't mention, such as a pane newer than the file, opens at its default place.
func loadLayout(dir string) (*Dock, windowState) {
	var f layoutFile
	d := newDock()
	readPrefs(dir, layoutName, &f, func() int { return f.Version })
	if f.Version != prefsVersion {
		return d, windowState{}
	}
	seen := map[PaneKind]bool{}
	d.Root = sanitize(f.Dock, seen, 0).normalize()
	for _, k := range f.Closed {
		seen[k] = true
	}
	for _, k := range paneKinds {
		if !seen[k] {
			d.place(k)
		}
	}
	w := f.Window
	if w.Width < 320 || w.Height < 200 || w.Width > 100000 || w.Height > 100000 {
		w.Width, w.Height = 0, 0 // the app's default size
	}
	return d, w
}

// sanitize keeps what a hand-edited or damaged file can't break: known kinds once each, splits
// with both sides, fractions in range and a bounded depth.
func sanitize(n *dockNode, seen map[PaneKind]bool, depth int) *dockNode {
	if n == nil || depth > maxDockDepth {
		return nil
	}
	if n.Axis != "" {
		if n.Axis != SplitColumns && n.Axis != SplitRows {
			return nil
		}
		frac := n.Frac
		if frac != frac { // NaN
			frac = 0.5
		}
		return &dockNode{Axis: n.Axis, Frac: min(max(frac, minFrac), maxFrac),
			A: sanitize(n.A, seen, depth+1), B: sanitize(n.B, seen, depth+1)}
	}
	s := &dockNode{Active: n.Active}
	for _, k := range n.Tabs {
		if knownKind(k) && !seen[k] {
			seen[k] = true
			s.Tabs = append(s.Tabs, k)
		}
	}
	return s
}

// layoutData is what layout.json would hold now.
func layoutData(d *Dock, w windowState) []byte {
	f := layoutFile{Version: prefsVersion, Dock: d.Root, Closed: []PaneKind{}, Window: w}
	for _, k := range paneKinds {
		if !d.Open(k) {
			f.Closed = append(f.Closed, k)
		}
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	return append(b, '\n')
}

// writeAtomic writes dir/name through a temporary file and a rename, so a crash mid-write
// leaves the old file whole.
func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, name))
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// prefs saves the layout shortly after it changes and at exit (D68). Writes run on one
// goroutine, so a slow disk never holds a frame and two writes never race.
type prefs struct {
	dir      string // "" in tests: nothing is read or written
	window   windowState
	settings settingsFile

	saved     []byte // the layout as last written
	pending   []byte // a changed layout waiting to settle
	changedAt time.Time
	writes    chan []byte
	done      chan struct{}
}

// settleTime is how long a layout must stay unchanged before it is written: a splitter drag
// writes once, not every frame.
const settleTime = time.Second

func (p *prefs) start(dir string, d *Dock) {
	p.dir = dir
	p.saved = layoutData(d, p.window)
	p.writes, p.done = make(chan []byte, 1), make(chan struct{})
	go func() {
		defer close(p.done)
		for b := range p.writes {
			if err := writeAtomic(p.dir, layoutName, b); err != nil {
				log.Printf("pulsemap: saving the layout: %v", err)
			}
		}
	}()
}

// tick compares the layout with what was written and hands a settled change to the writer. While
// a change waits it returns the time it will have settled, when the window must draw a frame
// even if nothing else happens.
func (p *prefs) tick(now time.Time, d *Dock) (wake time.Time) {
	if p.dir == "" {
		return
	}
	defer func() {
		if p.pending != nil {
			wake = p.changedAt.Add(settleTime)
		}
	}()
	b := layoutData(d, p.window) // a few hundred bytes: cheap enough for every frame
	switch {
	case bytes.Equal(b, p.saved):
		p.pending = nil
	case !bytes.Equal(b, p.pending):
		p.pending, p.changedAt = b, now
	case now.Sub(p.changedAt) >= settleTime:
		select {
		case <-p.writes: // drop an older write still queued; this one is newer
		default:
		}
		p.writes <- b
		p.saved, p.pending = b, nil
	}
	return
}

// flush writes the layout now and waits for the writer: at exit.
func (p *prefs) flush(d *Dock) {
	if p.dir == "" {
		return
	}
	if b := layoutData(d, p.window); !bytes.Equal(b, p.saved) {
		select {
		case <-p.writes:
		default:
		}
		p.writes <- b
	}
	close(p.writes)
	<-p.done
	p.dir = ""
}

// saveSettings writes settings.json at once; settings change rarely, by command.
func (p *prefs) saveSettings() {
	if p.dir == "" {
		return
	}
	b, _ := json.MarshalIndent(p.settings, "", "  ")
	if err := writeAtomic(p.dir, settingsName, append(b, '\n')); err != nil {
		log.Printf("pulsemap: saving settings: %v", err)
	}
}

// loadSettings reads settings.json from dir: the defaults if it is missing or bad.
func loadSettings(dir string) settingsFile {
	var s settingsFile
	readPrefs(dir, settingsName, &s, func() int { return s.Version })
	if s.Version != prefsVersion {
		return defaultSettings()
	}
	if s.Theme != "dark" && s.Theme != "light" {
		s.Theme = "follow"
	}
	s.LanesScale = lanesScale(s.LanesScale)
	return s
}

// UseConfigDir reads the layout and settings from dir and keeps them saved there from now on.
func (v *View) UseConfigDir(dir string) {
	v.dock, v.prefs.window = loadLayout(dir)
	v.prefs.settings = loadSettings(dir)
	v.prefs.start(dir, v.dock)
}
