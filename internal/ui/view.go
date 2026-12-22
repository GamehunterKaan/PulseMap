package ui

import (
	"image"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/detect"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// speeds are the playback rates the controls step through.
var speeds = []float64{0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128}

// pulseTravel is how long, in wall time, a pulse takes to cross an edge.
const pulseTravel = 800 * time.Millisecond

// player is the capture and its playback: what the bar controls and every pane reads.
type player struct {
	capture   *engine.Capture
	name      string
	path      string
	playhead  time.Duration
	playing   bool
	speedIdx  int
	lastNow   time.Time
	started   bool
	cancelled bool // indexing was cancelled; what was indexed stays

	follow bool          // a narrowed window moves with the playhead; see followPlayhead
	seen   time.Duration // the playhead when followPlayhead last looked
}

func (p *player) speed() float64 { return speeds[p.speedIdx] }

func (p *player) changeSpeed(d int) {
	p.speedIdx = min(max(p.speedIdx+d, 0), len(speeds)-1)
}

func (p *player) togglePlay() {
	if p.capture == nil {
		return
	}
	span := p.capture.Span()
	if !p.playing && p.playhead >= span.End-1 && p.capture.Progress().Done {
		p.playhead = span.Start // play again from the start
	}
	p.playing = !p.playing
	p.lastNow = time.Time{} // the time spent paused doesn't count as played (#79)
}

func (p *player) seek(t time.Duration) {
	if p.capture == nil {
		return
	}
	span := p.capture.Span()
	p.playhead = min(max(t, span.Start), span.End)
	p.follow = true
}

// step moves the playhead by a twentieth of the capture, forward or back.
func (p *player) step(dir int) {
	if p.capture == nil {
		return
	}
	span := p.capture.Span()
	p.seek(p.playhead + time.Duration(dir)*(span.End-span.Start)/20)
}

func (p *player) advance(now time.Time) {
	if p.capture == nil {
		return
	}
	span := p.capture.Span()
	if !p.started && span.End > span.Start {
		p.playhead, p.started = span.Start, true
	}
	if p.playing && !p.lastNow.IsZero() {
		p.playhead += time.Duration(float64(now.Sub(p.lastNow)) * p.speed())
		if p.playhead >= span.End {
			p.playhead = span.End
			if p.capture.Progress().Done {
				p.playing = false
			}
		}
	}
	p.lastNow = now
}

// indexing reports whether the capture is still being indexed.
func (p *player) indexing() bool {
	return p.capture != nil && !p.capture.Progress().Done && !p.cancelled
}

// View is the whole window: the bar above the panes, which sit in a dock the user arranges
// (D7, D40, D41), and the command list over them when it is open (D42).
type View struct {
	th      *Theme
	shared         // the capture, playback, filter, window, selection and window totals (shared.go)
	message string // the last error, shown in the bar until another open starts
	notice  notice // a passing message in the bar, such as an export's result

	export   exportJob   // export.go
	handoffs handoffs    //
	hooks    exportHooks // what tests replace

	dock      *Dock
	dockUI    dockUI
	focus     PaneKind // the pane with keyboard focus (D69); see focused
	bar       bar
	filterBar filterBar
	upd       updateStrip // the update question and notice (D210)

	// The command line's --at and --filter, for the first capture (startflags.go).
	pendingAt     *atTime
	pendingFilter *string
	atNote        string // a bad or clamped --at, after the bar's status until another capture opens
	memNote       string // why the capture's index is in memory, if it is (D152, confirmed in D205)
	commands      []command
	palette       palette
	prefs         prefs

	// Right-click menus (menu.go, D141).
	menu         contextMenu
	pointer      struct{}    // a tag over the whole window: where the last press was
	pressAt      image.Point // the last secondary press, in the window
	barH         int         // the bar's height in the last frame: the dock starts below it
	wasTyping    bool        // a text field had the caret in the last frame
	menuKey      atomic.Bool // the Menu key was pressed (app_windows.go)
	keyDown      atomic.Bool // a key was pressed since the last frame (app_windows.go; D147(6))
	toClipboard  *string     // text a menu entry copied, written on the next frame
	pasteToField bool        // a menu's Paste, carried out on the next frame

	// Opening runs off the frame (D62); the result arrives here and wake redraws the window.
	opened   chan openResult
	opening  string // base name of the file being opened, if any
	openGen  int    // counts opens; only the latest one's result is used
	choosing bool   // the file dialog is up
	picked   chan pickResult
	owner    uintptr        // the window handle, for the file dialog's owner
	closing  sync.WaitGroup // captures closing off the frame (closeCapture)

	// The index cache (D23): nil when there is none, and captures open uncached. cacheNote is
	// for the bar: a fault (the cache couldn't be used) or that it was cleared.
	cache      *engine.Cache
	cacheNote  string
	cacheFault bool
	clearing   bool
	cleared    chan error

	// The Windows app theme, read by a registry watcher (D73): 0 unknown (not following, as
	// in tests), 1 light, 2 dark.
	system   atomic.Int32
	contrast atomic.Pointer[sysColors] // the contrast theme's colours, nil without one (D340)
	titleBar int                       // the title bar's state as last set, same coding

	// Detection on the open capture (D190(1)); nil with none. Tests set noDetect, so findings come
	// only from the stand-ins they set.
	detect *detect.Run
	// findingsAt is when the findings settings last changed, waiting 1 s to settle before they
	// are saved and detection reruns (S3); zero with findingsDirty: stamped on the next frame.
	findingsAt    time.Time
	findingsDirty bool
	noDetect      bool

	panes map[PaneKind]pane // one of each registered kind (pane.go)
	graph Graph             // the Graph pane's state, kept here so it is reset in place
}

type pickResult struct {
	path string // "" if the user cancelled
	err  error
}

type openResult struct {
	gen  int // which open it answers: one replaced or cancelled since is dropped
	path string
	c    *engine.Capture
	err  error
	note string // the capture opened, but without the index cache: why
}

func NewView(th *Theme) *View {
	v := &View{th: th, dock: newDock(), prefs: prefs{settings: defaultSettings()}, opened: make(chan openResult, 1), picked: make(chan pickResult, 1), cleared: make(chan error, 1)}
	v.speedIdx = 2
	v.hooks = defaultExportHooks()
	v.resetShared()
	v.makePanes()
	v.commands = v.buildCommands()
	return v
}

// Open replaces the current capture, waiting for the open. Tests use it; the window uses
// openAsync.
func (v *View) Open(path string) error {
	v.openGen++
	r := v.openCapture(path)
	r.gen = v.openGen
	v.opened <- r
	v.receive()
	return r.err
}

// openAsync opens path on another goroutine, so a slow disk never stalls a frame (D62).
func (v *View) openAsync(path string) {
	// An open file dialog changes the working folder, and an export opens the capture's path again.
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	v.message = ""
	v.opening = filepath.Base(path)
	v.openGen++
	gen := v.openGen
	go func() {
		r := v.openCapture(path)
		r.gen = gen
		v.opened <- r
		v.redraw()
	}()
}

// cancelOpening gives up on an open that hasn't returned, such as one stuck on a pipe or a
// stalled share (#18, 10b): its result, whenever it comes, is dropped and its capture closed.
func (v *View) cancelOpening() {
	if v.opening != "" {
		v.openGen++
		v.opening = ""
	}
}

func (v *View) redraw() {
	if v.wake != nil {
		v.wake()
	}
}

// receive applies the file dialog's choice and an opened capture, if either has arrived.
func (v *View) receive() {
	select {
	case r := <-v.picked:
		v.choosing = false
		if r.err != nil {
			v.message = r.err.Error()
		} else if r.path != "" {
			v.openAsync(r.path)
		}
	default:
	}
	select {
	case r := <-v.opened:
		if r.gen != v.openGen { // replaced or cancelled meanwhile
			if r.c != nil {
				v.closeCapture(r.c)
			}
			break
		}
		v.opening = ""
		if r.err != nil {
			v.message = "Couldn't open " + filepath.Base(r.path) + ": " + r.err.Error()
			return
		}
		v.stopDetect()
		if v.capture != nil && !v.retireCapture() { // an export reading it closes it when it stops
			v.closeCapture(v.capture)
		}
		if v.capture != nil {
			v.atNote, v.pendingAt = "", nil // --at was about the first capture (#83)
		}
		v.player = player{capture: r.c, name: filepath.Base(r.path), path: r.path, playing: true, speedIdx: v.speedIdx}
		if !v.noDetect { // before any pane or filter sees the capture, so a finding filter waits
			v.detect = detect.Start(r.c, clone(v.prefs.settings.Findings.Config), v.redraw)
		}
		v.menu.open = false // it was for the old capture's items
		v.resetShared()
		v.bar.endpoints = 0     // counted again, even at the same number of packets (#84)
		v.filterBar.setText("") // a new capture opens unfiltered
		v.message = ""
		if v.cache != nil || r.note != "" {
			v.cacheNote, v.cacheFault = r.note, r.note != ""
		}
		v.memNote = ""
		if err := r.c.IndexInMemory(); err != nil {
			v.memNote = "index kept in memory: " + err.Error()
		}
		for _, k := range paneKinds {
			if p := v.panes[k]; p != nil {
				p.reset()
			}
		}
	default:
	}
	select {
	case err := <-v.cleared:
		v.clearing = false
		v.cacheNote, v.cacheFault = "index cache cleared", false
		if err != nil {
			v.cacheNote, v.cacheFault = "couldn't clear the index cache: "+err.Error(), true
		}
	default:
	}
}

// cancelIndexing stops indexing; what was indexed so far stays (D24). The indexer may take a
// while to stop, on a stalled share say, so the frame doesn't wait for it (#82).
func (v *View) cancelIndexing() {
	if v.indexing() {
		v.cancelled = true
		c := v.capture
		go func() {
			c.Cancel()
			v.redraw()
		}()
	}
}

// closeCapture closes c off the frame, since Close waits for the indexer to stop (#82).
func (v *View) closeCapture(c *engine.Capture) {
	v.closing.Go(func() { c.Close() })
}

// travel is how far back in capture time the pulses on screen reach: pulseTravel at the
// current speed.
func (v *View) travel() time.Duration { return time.Duration(float64(pulseTravel) * v.speed()) }

// Title is the window title.
func (v *View) Title() string {
	if v.name == "" {
		return "PulseMap"
	}
	return v.name + " — PulseMap"
}

// followSystem starts following the Windows app theme: the window calls it once.
func (v *View) followSystem() {
	v.readSystem()
	watchSystemTheme(func() { v.readSystem(); v.redraw() })
}

// readSystem reads Windows' app theme and contrast theme.
func (v *View) readSystem() {
	v.contrast.Store(systemContrast())
	if systemDark() {
		v.system.Store(2)
	} else {
		v.system.Store(1)
	}
}

// applyTheme picks the palette the setting asks for (D73, D340) and keeps the title bar in step.
func (v *View) applyTheme() {
	p := v.th.Palette
	switch v.prefs.settings.Theme {
	case "dark":
		p = DarkPalette
	case "light":
		p = LightPalette
	default:
		if c := v.contrast.Load(); c != nil {
			p = contrastPalette(*c)
		} else if s := v.system.Load(); s == 2 {
			p = DarkPalette
		} else if s == 1 {
			p = LightPalette
		}
	}
	if p != v.th.Palette {
		v.th = v.th.with(p)
	}
	bar := 1
	if p.dark() {
		bar = 2
	}
	if bar != v.titleBar && v.owner != 0 {
		setTitleBarDark(v.owner, p.dark())
		v.titleBar = bar
	}
}

// setTheme changes the theme setting and saves it.
func (v *View) setTheme(t string) {
	v.prefs.settings.Theme = t
	v.prefs.saveSettings()
}

// setLanesScale sets the Lanes pane's scale, "linear", "lane" or "log" (D126(4)), and saves it.
func (v *View) setLanesScale(s string) {
	v.prefs.settings.LanesScale = lanesScale(s)
	v.prefs.saveSettings()
}

// Frame handles input, advances the playhead and draws the window.
func (v *View) Frame(gtx layout.Context) layout.Dimensions {
	v.receive()
	v.receiveExport()
	// Where the last secondary press was, in the window: a menu opens there.
	pressed := v.keyDown.Swap(false) // a key press, seen by the window (app_windows.go)
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &v.pointer, Kinds: pointer.Press})
		if !ok {
			break
		}
		pressed = true
		if e, ok := ev.(pointer.Event); ok && e.Buttons.Contain(pointer.ButtonSecondary) {
			v.pressAt = e.Position.Round()
		}
	}
	// A notice stays at least noticeFor and until the next key press or click after that
	// (D147(6)), so one that came while the user was away is still there when they return.
	if n := &v.notice; n.text != "" {
		if n.until.IsZero() {
			n.until = gtx.Now.Add(noticeFor)
		}
		if gtx.Now.Before(n.until) {
			gtx.Execute(op.InvalidateCmd{At: n.until})
		} else if pressed {
			*n = notice{}
		}
	}
	v.wasTyping = v.typing(gtx)
	menuKey := v.menuKey.Swap(false) // pressed over the command list or a menu, it does nothing
	if !v.palette.open && !v.menu.open {
		// Window-wide shortcuts; while the command list is open its search box takes the keys,
		// and while the filter field has the caret it takes all but Ctrl chords, F6 and F10 (S6).
		v.shortcuts(gtx, v.wasTyping)
		if menuKey {
			v.openFocusedMenu(v.wasTyping)
		}
	}
	v.advance(gtx.Now)
	v.applyStart()
	v.followPlayhead()
	if at := v.refreshShared(gtx.Now); !at.IsZero() {
		gtx.Execute(op.InvalidateCmd{At: at})
	}
	v.applyTheme()
	defer func() {
		if at := v.prefs.tick(gtx.Now, v.dock); !at.IsZero() {
			gtx.Execute(op.InvalidateCmd{At: at})
		}
		if at := v.settleFindings(gtx.Now); !at.IsZero() {
			gtx.Execute(op.InvalidateCmd{At: at})
		}
	}()
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, v.th.Background)
	root := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops) // under everything: every press reaches it
	event.Op(gtx.Ops, &v.pointer)

	barH := v.bar.Layout(gtx, v.th, v)
	barH += v.updateFrame(gtx, barH) // under the toolbar, pushing the panes down (D210(4))
	v.barH = barH
	off := op.Offset(image.Pt(0, barH)).Push(gtx.Ops)
	dg := gtx
	dg.Constraints = layout.Exact(image.Pt(size.X, max(size.Y-barH, 0)))
	v.dockUI.Layout(dg, v.th, v.dock, v.focused(), v.drawPane)
	off.Pop()
	if v.dockUI.clicked != "" {
		v.focus = v.dockUI.clicked
		// A press in a pane takes the caret out of any field, the filter's included, but not
		// one on the pane's own field: that field takes it.
		if t, ok := v.panes[v.dockUI.clicked].(typer); !ok || !t.fieldAt(v.dockUI.clickedAt) {
			gtx.Execute(key.FocusCmd{})
		}
		gtx.Execute(op.InvalidateCmd{}) // redraw the ring
	}
	if a := v.dockUI.menuAsked; a.kind != "" && v.capture != nil && !v.palette.open {
		if m, ok := v.panes[a.kind].(menuer); ok {
			if item, ok := m.menuAt(a.local); ok {
				v.openItemMenu(a.kind, item, v.pressAt)
			}
		}
	}
	root.Pop()

	if v.palette.open {
		v.palette.Layout(gtx, v.th, v)
	}
	if v.menu.open {
		v.menu.Layout(gtx, v.th)
		gtx.Execute(op.InvalidateCmd{}) // an entry run changes what the panes show
	}
	v.flushClipboard(gtx)
	if v.playing || v.indexing() {
		gtx.Execute(op.InvalidateCmd{})
	}
	return layout.Dimensions{Size: size}
}

// hint fills a pane and centres a muted line of text in it.
func hint(gtx layout.Context, th *Theme, s string) {
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	pad := gtx.Dp(8)
	room := image.Rectangle{Max: size}.Inset(pad)
	size14 := func(s string) image.Point {
		m := op.Record(gtx.Ops)
		l := material.Label(th.M, unit.Sp(14), s)
		g := gtx
		g.Constraints = layout.Constraints{Max: image.Pt(1<<20, 1<<20)}
		sz := l.Layout(g).Size
		m.Stop()
		return sz
	}
	lines := room.Dy() / max(size14("Ag").Y, 1)
	for _, w := range strings.Fields(s) { // a word cut in two, or no line, says nothing
		if lines < 1 || size14(w).X > room.Dx() {
			return
		}
	}
	l := material.Label(th.M, unit.Sp(14), s)
	l.Color, l.MaxLines, l.Alignment = th.TextMuted, lines, text.Middle
	m := op.Record(gtx.Ops)
	g := gtx
	g.Constraints = layout.Constraints{Max: room.Size()}
	sz := l.Layout(g).Size
	call := m.Stop()
	at := room.Min.Add(room.Size().Sub(sz).Div(2))
	st := op.Offset(at).Push(gtx.Ops)
	call.Add(gtx.Ops)
	st.Pop()
	logText(s, s, image.Rectangle{Min: at, Max: at.Add(sz)}, room)
}

// exitWait is how long closing the window waits for a cancelled export and an indexer to stop.
// Past it the capture is left open for the process's exit, which is safer than closing it under a
// read.
var exitWait = 2 * time.Second

// Close stops the panes and releases the capture, waiting at most exitWait.
func (v *View) Close() {
	v.stopDetect()
	v.stopUpdateCheck()
	deadline := time.Now().Add(exitWait)
	stopped := v.stopExportAtExit()
	v.handoffs.cleanAtExit()
	for _, k := range paneKinds {
		if p := v.panes[k]; p != nil {
			p.stop()
		}
	}
	if v.capture != nil && stopped {
		v.closeCapture(v.capture)
	}
	closed := make(chan struct{})
	go func() { v.closing.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Until(deadline)):
	}
	v.prefs.flush(v.dock)
}

// setFindingsConfig makes c the findings settings; 1 s after the last change they are saved and
// detection reruns (S3), not on every keystroke.
func (v *View) setFindingsConfig(c detect.Config) {
	c.Normalize()
	v.prefs.settings.Findings.Config = c
	v.findingsDirty, v.findingsAt = true, time.Time{}
}

// settleFindings saves and reruns once the findings settings have been still for settleTime;
// while they wait it returns when to look again.
func (v *View) settleFindings(now time.Time) time.Time {
	if !v.findingsDirty {
		return time.Time{}
	}
	if v.findingsAt.IsZero() {
		v.findingsAt = now
	}
	if at := v.findingsAt.Add(settleTime); now.Before(at) {
		return at
	}
	v.findingsDirty = false
	v.prefs.saveSettings()
	if v.detect != nil {
		v.detect.Rerun(clone(v.prefs.settings.Findings.Config))
	}
	return time.Time{}
}

// servedRules are the watch rules the findings shown were made with; none before any list.
func (v *View) servedRules() []detect.WatchRule {
	if v.detect == nil {
		return nil
	}
	cfg, _ := v.detect.Served()
	return cfg.Watch
}

// stopDetect stops detection on the current capture; its findings stay served.
func (v *View) stopDetect() {
	if v.detect != nil {
		v.detect.Stop()
		v.detect = nil
	}
}

// chooseCapture shows the file dialog off the frame and opens what the user picks (D59).
func (v *View) chooseCapture() {
	if v.choosing { // an open still under way is replaced by the new one
		return
	}
	v.choosing = true
	owner, pick := v.owner, v.hooks.pickOpen
	go func() {
		path, err := pick(owner)
		v.picked <- pickResult{path, err}
		v.redraw()
	}()
}
