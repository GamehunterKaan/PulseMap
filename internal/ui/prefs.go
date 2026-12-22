package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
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
	// Findings is detection's overrides (S2): kinds off, thresholds, watch rules. Overrides only.
	Findings findingsSettings `json:"findings,omitzero"`
}

// findingsSettings is detect's Config as settings.json keeps it. It is read leniently: an entry
// that can't be read is dropped, never the file (the theme survives), and the rest normalized.
type findingsSettings struct{ detect.Config }

func (f *findingsSettings) UnmarshalJSON(b []byte) error {
	f.Config = detect.Config{}
	dropped := false
	each := func(raw json.RawMessage, v any) bool { // decodes one entry; false drops it
		if json.Unmarshal(raw, v) != nil {
			dropped = true
			return false
		}
		return true
	}
	var top map[string]json.RawMessage
	each(b, &top)
	var offs []json.RawMessage
	if top["off"] != nil && each(top["off"], &offs) {
		for _, o := range offs {
			var k string
			if each(o, &k) {
				f.Off = append(f.Off, k)
			}
		}
	}
	var kinds map[string]json.RawMessage
	if top["thresholds"] != nil && each(top["thresholds"], &kinds) {
		for kind, raw := range kinds {
			var keys map[string]json.RawMessage
			if !each(raw, &keys) {
				continue
			}
			for key, rv := range keys {
				var v float64
				if each(rv, &v) {
					if f.Thresholds == nil {
						f.Thresholds = map[string]map[string]float64{}
					}
					if f.Thresholds[kind] == nil {
						f.Thresholds[kind] = map[string]float64{}
					}
					f.Thresholds[kind][key] = v
				}
			}
		}
	}
	var rules []json.RawMessage
	if top["watch"] != nil && each(top["watch"], &rules) {
		for _, r := range rules {
			var w detect.WatchRule
			if each(r, &w) {
				f.Watch = append(f.Watch, w)
			}
		}
	}
	if dropped {
		log.Printf("pulsemap: %s: some findings settings couldn't be read and were left out", settingsName)
	}
	f.Normalize()
	return nil
}

// clone is a deep copy of c: detect normalizes the Config it is given in place.
func clone(c detect.Config) detect.Config {
	out := detect.Config{Off: slices.Clone(c.Off), Watch: slices.Clone(c.Watch)}
	for kind, vals := range c.Thresholds {
		if out.Thresholds == nil {
			out.Thresholds = map[string]map[string]float64{}
		}
		out.Thresholds[kind] = maps.Clone(vals)
	}
	return out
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
// or has another version is moved aside to name.bad and logged once. False: use the defaults, not
// v, which may hold part of a damaged file.
func readPrefs(dir, name string, v any, version func() int) bool {
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false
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
	return err == nil
}

// loadLayout reads layout.json from dir: the default layout if it is missing or bad. Every pane
// kind the file doesn't mention, such as a pane newer than the file, opens at its default place.
func loadLayout(dir string) (*Dock, windowState) {
	var f layoutFile
	d := newDock()
	if !readPrefs(dir, layoutName, &f, func() int { return f.Version }) {
		return d, windowState{}
	}
	seen := map[PaneKind]bool{}
	d.Root = sanitize(f.Dock, seen, 0).normalize()
	for _, k := range f.Closed {
		seen[k] = true
	}
	for _, k := range paneKinds {
		if !seen[k] && k != PaneSettings { // opened by hand only (D172)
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

// latest hands values to one goroutine that writes them, so a slow disk never holds a frame and
// two writes never race. A value put while an older one waits replaces it.
type latest[T any] struct {
	next chan T
	done chan struct{}
}

func newLatest[T any](write func(T)) latest[T] {
	l := latest[T]{make(chan T, 1), make(chan struct{})}
	go func() {
		defer close(l.done)
		for v := range l.next {
			write(v)
		}
	}()
	return l
}

// put is called by the frame goroutine only.
func (l latest[T]) put(v T) {
	select {
	case <-l.next: // drop an older one still queued
	default:
	}
	l.next <- v
}

// stop waits for what was put to be written.
func (l latest[T]) stop() {
	close(l.next)
	<-l.done
}

// prefs saves the layout shortly after it changes and at exit (D68), and the settings when one
// changes.
type prefs struct {
	dir      string // "" in tests: nothing is read or written
	window   windowState
	settings settingsFile

	saved     []byte // the layout as last written
	pending   []byte // a changed layout waiting to settle
	changedAt time.Time
	layouts   latest[[]byte]
	changes   latest[settingsFile]
}

// settleTime is how long a layout must stay unchanged before it is written: a splitter drag
// writes once, not every frame.
const settleTime = time.Second

func (p *prefs) start(dir string, d *Dock) {
	p.dir = dir
	p.saved = layoutData(d, p.window)
	p.layouts = newLatest(func(b []byte) {
		if err := writeAtomic(dir, layoutName, b); err != nil {
			log.Printf("pulsemap: saving the layout: %v", err)
		}
	})
	was := p.settings.clone() // as this copy last read or saved them
	p.changes = newLatest(func(now settingsFile) {
		if err := saveSettings(dir, was, now); err != nil {
			log.Printf("pulsemap: saving settings: %v", err)
			return // the next save brings this change too
		}
		was = now
	})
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
		p.layouts.put(b)
		p.saved, p.pending = b, nil
	}
	return
}

// flush writes the layout now and waits for it and the settings to be written: at exit.
func (p *prefs) flush(d *Dock) {
	if p.dir == "" {
		return
	}
	if b := layoutData(d, p.window); !bytes.Equal(b, p.saved) {
		p.layouts.put(b)
	}
	p.layouts.stop()
	p.changes.stop()
	p.dir = ""
}

// saveSettings saves what changed in the settings, off the frame; they change rarely, by command.
func (p *prefs) saveSettings() {
	if p.dir != "" {
		p.changes.put(p.settings.clone())
	}
}

func (s settingsFile) clone() settingsFile {
	s.Findings.Config = clone(s.Findings.Config)
	return s
}

// saveSettings writes to dir/settings.json what differs between was and now, and leaves the rest
// as the file has it: another copy of PulseMap may have changed that since this one read it (#81).
func saveSettings(dir string, was, now settingsFile) error {
	defer lockSettings()()
	if file, ok := readSettings(dir); ok {
		now = mergeSettings(file, was, now)
	}
	b, _ := json.MarshalIndent(now, "", "  ")
	return writeAtomic(dir, settingsName, append(b, '\n'))
}

// mergeSettings is file with the changes that turn was into now: each setting, threshold, kind
// switched off and watch rule by itself.
func mergeSettings(file, was, now settingsFile) settingsFile {
	if now.Theme != was.Theme {
		file.Theme = now.Theme
	}
	if now.LanesScale != was.LanesScale {
		file.LanesScale = now.LanesScale
	}
	f, w, n := &file.Findings, was.Findings, now.Findings
	f.Off = mergeList(f.Off, w.Off, n.Off)
	f.Watch = mergeList(f.Watch, w.Watch, n.Watch)
	for kind, vals := range w.Thresholds {
		for key := range vals {
			if _, ok := n.Thresholds[kind][key]; !ok {
				delete(f.Thresholds[kind], key)
			}
		}
	}
	for kind, vals := range n.Thresholds {
		for key, v := range vals {
			if old, ok := w.Thresholds[kind][key]; ok && old == v {
				continue
			}
			if f.Thresholds == nil {
				f.Thresholds = map[string]map[string]float64{}
			}
			if f.Thresholds[kind] == nil {
				f.Thresholds[kind] = map[string]float64{}
			}
			f.Thresholds[kind][key] = v
		}
	}
	f.Normalize()
	return file
}

// mergeList is file with what now added to was at its end and without what now took out of it;
// now itself, in its order, when nobody else changed the file.
func mergeList[T comparable](file, was, now []T) []T {
	if slices.Equal(file, was) {
		return now
	}
	out := slices.DeleteFunc(slices.Clone(file), func(x T) bool { return slices.Contains(was, x) && !slices.Contains(now, x) })
	for _, x := range now {
		if !slices.Contains(was, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// loadSettings reads settings.json from dir: the defaults if it is missing or bad.
func loadSettings(dir string) settingsFile {
	defer lockSettings()()
	s, ok := readSettings(dir)
	if !ok {
		return defaultSettings()
	}
	return s
}

// readSettings reads settings.json from dir with the lock held; false if it is missing or bad.
func readSettings(dir string) (settingsFile, bool) {
	var s settingsFile
	if !readPrefs(dir, settingsName, &s, func() int { return s.Version }) {
		return s, false
	}
	if s.Theme != "dark" && s.Theme != "light" {
		s.Theme = "follow"
	}
	s.LanesScale = lanesScale(s.LanesScale)
	return s, true
}

// UseConfigDir reads the layout and settings from dir and keeps them saved there from now on.
func (v *View) UseConfigDir(dir string) {
	v.dock, v.prefs.window = loadLayout(dir)
	v.prefs.settings = loadSettings(dir)
	v.prefs.start(dir, v.dock)
}
