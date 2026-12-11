package ui

import (
	"image"
	"path/filepath"
	"time"

	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// speeds are the playback rates the controls step through.
var speeds = []float64{0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128}

// pulseTravel is how long, in wall time, a pulse takes to cross an edge.
const pulseTravel = 800 * time.Millisecond

// View is the whole window: the Graph pane above the Timeline pane, with a draggable
// splitter between them (M0; docking replaces the fixed split in M1, D7).
type View struct {
	th       *Theme
	capture  *engine.Capture
	name     string
	message  string // shown instead of the panes when there is no capture
	playhead time.Duration
	playing  bool
	speedIdx int
	lastNow  time.Time
	started  bool

	split     float32 // share of the height given to the Graph pane
	splitDrag struct{}

	graph    Graph
	timeline Timeline
}

func NewView(th *Theme) *View {
	return &View{th: th, speedIdx: 2, split: 0.78, message: "Open a capture: pulsemap <file.pcap | file.pcapng>"}
}

// Open replaces the current capture. On failure the message says why.
func (v *View) Open(path string) error {
	c, err := engine.Open(path)
	if err != nil {
		v.message = "Couldn't open " + filepath.Base(path) + ": " + err.Error()
		return err
	}
	if v.capture != nil {
		v.capture.Close()
	}
	v.capture, v.name = c, filepath.Base(path)
	v.graph = Graph{}
	v.timeline = Timeline{}
	v.playhead, v.playing, v.started, v.lastNow = 0, true, false, time.Time{}
	return nil
}

// Title is the window title.
func (v *View) Title() string {
	if v.name == "" {
		return "PulseMap"
	}
	return v.name + " — PulseMap"
}

func (v *View) speed() float64 { return speeds[v.speedIdx] }

func (v *View) changeSpeed(d int) {
	v.speedIdx = min(max(v.speedIdx+d, 0), len(speeds)-1)
}

func (v *View) togglePlay() {
	if v.capture == nil {
		return
	}
	span := v.capture.Span()
	if !v.playing && v.playhead >= span.End-1 && v.capture.Progress().Done {
		v.playhead = span.Start // play again from the start
	}
	v.playing = !v.playing
}

func (v *View) seek(t time.Duration) {
	if v.capture == nil {
		return
	}
	span := v.capture.Span()
	v.playhead = min(max(t, span.Start), span.End)
}

// Frame handles input, advances the playhead and draws the window.
func (v *View) Frame(gtx layout.Context) layout.Dimensions {
	v.keys(gtx)
	v.advance(gtx.Now)
	size := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: size}, v.th.Background)
	if v.capture == nil {
		l := material.Label(v.th.M, unit.Sp(16), v.message)
		l.Color = v.th.TextMuted
		layout.Center.Layout(gtx, l.Layout)
		return layout.Dimensions{Size: size}
	}

	divider := gtx.Dp(6)
	top := int(v.split*float32(size.Y)) - divider/2
	travel := time.Duration(float64(pulseTravel) * v.speed())

	g := gtx
	g.Constraints = layout.Exact(image.Pt(size.X, top))
	st := clip.Rect(image.Rectangle{Max: g.Constraints.Max}).Push(gtx.Ops)
	v.graph.Layout(g, v.th, v.capture, v.playhead, travel)
	st.Pop()

	v.splitter(gtx, image.Rect(0, top, size.X, top+divider), size.Y)

	t := gtx
	t.Constraints = layout.Exact(image.Pt(size.X, size.Y-top-divider))
	off := op.Offset(image.Pt(0, top+divider)).Push(gtx.Ops)
	st = clip.Rect(image.Rectangle{Max: t.Constraints.Max}).Push(gtx.Ops)
	v.timeline.Layout(t, v.th, v)
	st.Pop()
	off.Pop()

	if v.playing || !v.capture.Progress().Done {
		gtx.Execute(op.InvalidateCmd{})
	}
	return layout.Dimensions{Size: size}
}

func (v *View) advance(now time.Time) {
	if v.capture == nil {
		return
	}
	span := v.capture.Span()
	if !v.started && span.End > span.Start {
		v.playhead, v.started = span.Start, true
	}
	if v.playing && !v.lastNow.IsZero() {
		v.playhead += time.Duration(float64(now.Sub(v.lastNow)) * v.speed())
		if v.playhead >= span.End {
			v.playhead = span.End
			if v.capture.Progress().Done {
				v.playing = false
			}
		}
	}
	v.lastNow = now
}

func (v *View) splitter(gtx layout.Context, r image.Rectangle, height int) {
	fillRect(gtx.Ops, r, v.th.Divider)
	area := clip.Rect(r).Push(gtx.Ops)
	event.Op(gtx.Ops, &v.splitDrag)
	pointer.CursorRowResize.Add(gtx.Ops)
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: &v.splitDrag, Kinds: pointer.Drag})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok {
			v.split = min(max((float32(r.Min.Y)+pe.Position.Y)/float32(height), 0.3), 0.9)
		}
	}
}

// keys: Space plays or pauses, + and − change speed, ← and → step 5% of the capture, Home rewinds.
func (v *View) keys(gtx layout.Context) {
	for {
		ev, ok := gtx.Event(
			key.Filter{Name: key.NameSpace},
			key.Filter{Name: "+"}, key.Filter{Name: "="}, key.Filter{Name: "-"},
			key.Filter{Name: key.NameLeftArrow}, key.Filter{Name: key.NameRightArrow},
			key.Filter{Name: key.NameHome},
		)
		if !ok {
			return
		}
		e, ok := ev.(key.Event)
		if !ok || e.State != key.Press || v.capture == nil {
			continue
		}
		step := (v.capture.Span().End - v.capture.Span().Start) / 20
		switch e.Name {
		case key.NameSpace:
			v.togglePlay()
		case "+", "=":
			v.changeSpeed(+1)
		case "-":
			v.changeSpeed(-1)
		case key.NameLeftArrow:
			v.seek(v.playhead - step)
		case key.NameRightArrow:
			v.seek(v.playhead + step)
		case key.NameHome:
			v.seek(v.capture.Span().Start)
		}
	}
}

// Close releases the capture.
func (v *View) Close() {
	if v.capture != nil {
		v.capture.Close()
	}
}
