package ui

import (
	"image"
	"path/filepath"
	"time"

	"gioui.org/io/key"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// speeds are the playback rates the controls step through.
var speeds = []float64{0.25, 0.5, 1, 2, 4, 8, 16, 32, 64, 128}

// pulseTravel is how long, in wall time, a pulse takes to cross an edge.
const pulseTravel = 800 * time.Millisecond

// View is the whole window: the panes in a dock the user arranges (D7, D40).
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

	dock   *Dock
	dockUI dockUI

	graph    Graph
	timeline Timeline
}

func NewView(th *Theme) *View {
	return &View{th: th, speedIdx: 2, dock: newDock(), message: "Open a capture: pulsemap <file.pcap | file.pcapng>"}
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

	travel := time.Duration(float64(pulseTravel) * v.speed())
	v.dockUI.Layout(gtx, v.th, v.dock, func(gtx layout.Context, k PaneKind) {
		switch k {
		case PaneGraph:
			v.graph.Layout(gtx, v.th, v.capture, v.playhead, travel)
		case PaneTimeline:
			v.timeline.Layout(gtx, v.th, v)
		default:
			placeholder(gtx, v.th, k)
		}
	})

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

// placeholder stands in for a pane that arrives in M2, so docking can be tried with all six (D40).
func placeholder(gtx layout.Context, th *Theme, k PaneKind) {
	fillRect(gtx.Ops, image.Rectangle{Max: gtx.Constraints.Max}, th.Background)
	l := material.Label(th.M, unit.Sp(14), k.Title()+" arrives in M2")
	l.Color = th.TextMuted
	layout.Center.Layout(gtx, l.Layout)
}

// Close releases the capture.
func (v *View) Close() {
	if v.capture != nil {
		v.capture.Close()
	}
}
