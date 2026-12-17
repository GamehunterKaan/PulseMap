package ui

import (
	"image"
	"image/color"

	"gioui.org/f32"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

// dockUI draws a Dock and turns pointer input on its tabs and splitters into Dock operations.
// Tabs are dragged with raw pointer events and our own hit test over the stacks' rectangles
// (spike S15): a press on a tab keeps receiving the drag wherever the pointer goes.
type dockUI struct {
	closers map[PaneKind]*widget.Clickable
	stacks  []stackRect // this frame's stacks
	hit     []stackRect // the last frame's stacks: drops are hit-tested against what was drawn
	panes   []paneRect  // this frame's visible panes' content
	tabs    []paneRect  // this frame's tabs

	focus     PaneKind    // the focused pane, drawn with a ring
	clicked   PaneKind    // a pane pressed this frame (its tab or its content), to take focus
	clickedAt image.Point // where in clicked's content, pane-local; outside it for its tab
	// menuAsked is a secondary press in a pane's content this frame: the pane and where in it.
	menuAsked struct {
		kind  PaneKind
		local image.Point
	}

	drag struct {
		kind              PaneKind
		pressed, dragging bool
		pressAt, at       f32.Point // dock coordinates
	}
}

type stackRect struct {
	node *dockNode
	r    image.Rectangle // tab strip and content
}

type paneRect struct {
	kind PaneKind
	r    image.Rectangle
}

// tabTag is a tab's pointer tag: there is one pane of each kind, so the kind identifies it.
type tabTag struct{ k PaneKind }

// paneTag watches presses anywhere in a pane's content, passing them on, for focus.
type paneTag struct{ k PaneKind }

const (
	tabStripDp  = 28
	splitterDp  = 5
	dragStartDp = 6
)

// paneFunc draws a pane's content into gtx.Constraints.Max.
type paneFunc func(gtx layout.Context, k PaneKind)

// Layout draws the dock into gtx.Constraints.Max, with a ring around focus. It returns true
// when the dock changed; u.clicked names a pane the pointer pressed.
func (u *dockUI) Layout(gtx layout.Context, th *Theme, d *Dock, focus PaneKind, pane paneFunc) bool {
	u.focus, u.clicked = focus, ""
	u.menuAsked.kind = ""
	size := gtx.Constraints.Max
	u.hit, u.stacks = u.stacks, u.hit[:0]
	u.panes, u.tabs = u.panes[:0], u.tabs[:0]
	if u.drag.pressed {
		for {
			ev, ok := gtx.Event(key.Filter{Name: key.NameEscape})
			if !ok {
				break
			}
			if e, ok := ev.(key.Event); ok && e.State == key.Press {
				u.drag.pressed, u.drag.dragging = false, false
			}
		}
	}
	if d.Root == nil {
		fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
		l := material.Label(th.M, unit.Sp(15), "No panes open. Reopen one from the command list (Ctrl+Shift+P), or reset the layout.")
		l.Color = th.TextMuted
		l.Alignment = text.Middle
		layout.Center.Layout(gtx, l.Layout)
		return false
	}
	changed := u.node(gtx, th, d, d.Root, image.Rectangle{Max: size}, pane)
	if u.drag.dragging {
		u.drawDrag(gtx, th)
	}
	return changed
}

func (u *dockUI) node(gtx layout.Context, th *Theme, d *Dock, n *dockNode, r image.Rectangle, pane paneFunc) bool {
	if !n.isSplit() {
		return u.stack(gtx, th, d, n, r, pane)
	}
	gap := gtx.Dp(splitterDp)
	var ra, rb, rs image.Rectangle
	if n.Axis == SplitColumns {
		at := r.Min.X + int(n.Frac*float32(r.Dx())) - gap/2
		ra, rs, rb = image.Rect(r.Min.X, r.Min.Y, at, r.Max.Y), image.Rect(at, r.Min.Y, at+gap, r.Max.Y), image.Rect(at+gap, r.Min.Y, r.Max.X, r.Max.Y)
	} else {
		at := r.Min.Y + int(n.Frac*float32(r.Dy())) - gap/2
		ra, rs, rb = image.Rect(r.Min.X, r.Min.Y, r.Max.X, at), image.Rect(r.Min.X, at, r.Max.X, at+gap), image.Rect(r.Min.X, at+gap, r.Max.X, r.Max.Y)
	}
	a, b := n.A, n.B // a drop inside A may rebuild n
	changed := u.node(gtx, th, d, a, ra, pane)
	changed = u.node(gtx, th, d, b, rb, pane) || changed

	// The splitter; the split node itself is its pointer tag.
	fillRect(gtx.Ops, rs, th.Divider)
	area := clip.Rect(rs).Push(gtx.Ops)
	event.Op(gtx.Ops, n)
	if n.Axis == SplitColumns {
		pointer.CursorColResize.Add(gtx.Ops)
	} else {
		pointer.CursorRowResize.Add(gtx.Ops)
	}
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: n, Kinds: pointer.Drag})
		if !ok {
			break
		}
		pe, ok := ev.(pointer.Event)
		if !ok || !n.isSplit() {
			continue
		}
		f := (pe.Position.Y - float32(r.Min.Y)) / float32(r.Dy())
		if n.Axis == SplitColumns {
			f = (pe.Position.X - float32(r.Min.X)) / float32(r.Dx())
		}
		n.Frac = min(max(f, minFrac), maxFrac)
		changed = true
	}
	return changed
}

func (u *dockUI) stack(gtx layout.Context, th *Theme, d *Dock, n *dockNode, r image.Rectangle, pane paneFunc) bool {
	u.stacks = append(u.stacks, stackRect{n, r})
	strip := image.Rect(r.Min.X, r.Min.Y, r.Max.X, min(r.Min.Y+gtx.Dp(tabStripDp), r.Max.Y))
	fillRect(gtx.Ops, strip, th.Surface)
	changed := false

	x := strip.Min.X
	pad, closeW := gtx.Dp(12), gtx.Dp(18)
	tabs, active := append([]PaneKind(nil), n.Tabs...), n.Active // a click may change n
	title := func(s string, c color.NRGBA) (layout.Dimensions, op.CallOp) {
		l := material.Label(th.M, unit.Sp(13), s)
		l.Color, l.MaxLines = c, 1
		m := op.Record(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Constraints{Max: image.Pt(1<<20, strip.Dy())}
		return l.Layout(lg), m.Stop()
	}
	logTab := func(s, whole string, r, room image.Rectangle) { // in the strip, in dock coordinates
		textPane = strip
		logText(s, whole, r.Sub(strip.Min), room.Sub(strip.Min))
		textPane = image.Rectangle{}
	}
	first := 0 // where the strip starts: at the active tab when they don't all fit (#39)
	need := 0
	for _, k := range tabs {
		d, _ := title(k.Title(), th.Text)
		need += pad + d.Size.X + closeW + gtx.Dp(4) + 1
	}
	if need > strip.Dx() {
		first = active
	}
	for i, k := range tabs {
		if i < first {
			continue
		}
		tc := th.TextMuted
		if i == active {
			tc = th.Text
		}
		// The title shortens with "…" to the room before its ×; a tab with no room for a
		// shortened title isn't drawn, nor those after it (#39).
		room := strip.Max.X - x - pad - closeW - gtx.Dp(4)
		s := shorten(k.Title(), room, func(s string) int { d, _ := title(s, tc); return d.Size.X })
		if s == "" {
			break
		}
		dims, call := title(s, tc)
		tab := image.Rect(x, strip.Min.Y, x+pad+dims.Size.X+closeW+gtx.Dp(4), strip.Max.Y)
		tp := image.Pt(tab.Min.X+pad, tab.Min.Y+(tab.Dy()-dims.Size.Y)/2)
		logTab(s, k.Title(), image.Rectangle{Min: tp, Max: tp.Add(dims.Size)}, image.Rect(tp.X, strip.Min.Y, tp.X+room, strip.Max.Y))
		x = tab.Max.X + 1
		u.tabs = append(u.tabs, paneRect{k, tab})
		if i == active {
			fillRect(gtx.Ops, tab, th.Background)
			fillRect(gtx.Ops, image.Rect(tab.Min.X, tab.Min.Y, tab.Max.X, tab.Min.Y+gtx.Dp(2)), th.EdgeActive)
		}
		off := op.Offset(image.Pt(tab.Min.X+pad, tab.Min.Y+(tab.Dy()-dims.Size.Y)/2)).Push(gtx.Ops)
		call.Add(gtx.Ops)
		off.Pop()

		// Press, drag and release on the tab; positions arrive in dock coordinates.
		area := clip.Rect(tab).Push(gtx.Ops)
		event.Op(gtx.Ops, tabTag{k})
		area.Pop()
		if u.tabEvents(gtx, d, n, i, k) {
			changed = true
		}

		// The close button, a sibling above the tab's area so it takes its own presses.
		cr := image.Rect(tab.Max.X-closeW-gtx.Dp(2), tab.Min.Y, tab.Max.X-gtx.Dp(2), tab.Max.Y)
		c := u.closer(k)
		if c.Clicked(gtx) {
			d.Close(k)
			changed = true
		}
		logTab("×", "×", cr, strip)
		off = op.Offset(cr.Min).Push(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Exact(cr.Size())
		c.Layout(cg, func(gtx layout.Context) layout.Dimensions {
			l := material.Label(th.M, unit.Sp(13), "×")
			l.Color = th.TextMuted
			if c.Hovered() {
				l.Color = th.Text
			}
			return layout.Center.Layout(gtx, l.Layout)
		})
		off.Pop()
	}
	if changed || len(n.Tabs) == 0 || n.isSplit() {
		gtx.Execute(op.InvalidateCmd{}) // redraw with the new tree
		return changed
	}

	content := image.Rect(r.Min.X, strip.Max.Y, r.Max.X, r.Max.Y)
	if content.Empty() {
		return false
	}
	k := n.Tabs[n.Active]
	u.panes = append(u.panes, paneRect{k, content})
	off := op.Offset(content.Min).Push(gtx.Ops)
	cl := clip.Rect(image.Rectangle{Max: content.Size()}).Push(gtx.Ops)
	pg := gtx
	pg.Constraints = layout.Exact(content.Size())
	textPane = content
	pane(pg, k)
	textPane = image.Rectangle{}
	cl.Pop()
	off.Pop()

	// Above the pane, passing presses through to it: a press anywhere in a pane focuses it.
	area := clip.Rect(content).Push(gtx.Ops)
	pass := pointer.PassOp{}.Push(gtx.Ops)
	event.Op(gtx.Ops, paneTag{k})
	pass.Pop()
	area.Pop()
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: paneTag{k}, Kinds: pointer.Press})
		if !ok {
			break
		}
		if e, ok := ev.(pointer.Event); ok {
			u.clicked, u.clickedAt = k, e.Position.Round().Sub(content.Min)
			if e.Buttons.Contain(pointer.ButtonSecondary) {
				u.menuAsked.kind, u.menuAsked.local = k, e.Position.Round().Sub(content.Min)
			}
		}
	}
	if k == u.focus {
		frame(gtx.Ops, content, gtx.Dp(2), th.Playhead)
	}
	return false
}

func (u *dockUI) closer(k PaneKind) *widget.Clickable {
	if u.closers == nil {
		u.closers = map[PaneKind]*widget.Clickable{}
	}
	c := u.closers[k]
	if c == nil {
		c = new(widget.Clickable)
		u.closers[k] = c
	}
	return c
}

// tabEvents handles the tab of kind k, the i'th of stack n: a click selects it, a drag past a
// few dp shows the drop zones and a release on one moves the pane there.
func (u *dockUI) tabEvents(gtx layout.Context, d *Dock, n *dockNode, i int, k PaneKind) bool {
	changed := false
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: tabTag{k}, Kinds: pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel})
		if !ok {
			break
		}
		e, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		switch e.Kind {
		case pointer.Press:
			if e.Buttons != pointer.ButtonPrimary {
				continue
			}
			u.drag.kind, u.drag.pressed, u.drag.dragging = k, true, false
			u.clicked, u.clickedAt = k, image.Pt(-1, -1)
			u.drag.pressAt, u.drag.at = e.Position, e.Position
		case pointer.Drag:
			if !u.drag.pressed || u.drag.kind != k {
				continue
			}
			u.drag.at = e.Position
			start := float32(gtx.Dp(dragStartDp))
			if dd := e.Position.Sub(u.drag.pressAt); dd.X*dd.X+dd.Y*dd.Y > start*start {
				u.drag.dragging = true
			}
			gtx.Execute(op.InvalidateCmd{})
		case pointer.Release:
			if !u.drag.pressed || u.drag.kind != k {
				continue
			}
			u.drag.at = e.Position
			if u.drag.dragging {
				if target, z := zoneAt(u.hit, e.Position); z != ZoneNone {
					d.Move(k, target, z)
				}
			} else if i < len(n.Tabs) && !n.isSplit() {
				n.Active = i
			}
			u.drag.pressed, u.drag.dragging = false, false
			changed = true
		case pointer.Cancel:
			u.drag.pressed, u.drag.dragging = false, false
		}
	}
	return changed
}

// zoneAt hit-tests p against stacks: the outer quarter of each side is that side's zone, the
// middle is the centre.
func zoneAt(stacks []stackRect, p f32.Point) (*dockNode, Zone) {
	for _, s := range stacks {
		r := s.r
		if !p.Round().In(r) || s.node.isSplit() {
			continue
		}
		fx := (p.X - float32(r.Min.X)) / float32(r.Dx())
		fy := (p.Y - float32(r.Min.Y)) / float32(r.Dy())
		switch {
		case fx < 0.25:
			return s.node, ZoneLeft
		case fx > 0.75:
			return s.node, ZoneRight
		case fy < 0.25:
			return s.node, ZoneTop
		case fy > 0.75:
			return s.node, ZoneBottom
		}
		return s.node, ZoneCentre
	}
	return nil, ZoneNone
}

// zonePreview is the part of r a pane dropped at z would take.
func zonePreview(r image.Rectangle, z Zone) image.Rectangle {
	switch z {
	case ZoneLeft:
		r.Max.X = r.Min.X + r.Dx()/2
	case ZoneRight:
		r.Min.X = r.Max.X - r.Dx()/2
	case ZoneTop:
		r.Max.Y = r.Min.Y + r.Dy()/2
	case ZoneBottom:
		r.Min.Y = r.Max.Y - r.Dy()/2
	}
	return r
}

// drawDrag draws, above every pane, the drop zone under the pointer and the dragged tab's name.
func (u *dockUI) drawDrag(gtx layout.Context, th *Theme) {
	if target, z := zoneAt(u.stacks, u.drag.at); z != ZoneNone {
		for _, s := range u.stacks {
			if s.node == target {
				pr := zonePreview(s.r, z).Inset(gtx.Dp(3))
				fillRect(gtx.Ops, pr, withAlpha(th.EdgeActive, 60))
				frame(gtx.Ops, pr, gtx.Dp(2), th.EdgeActive)
			}
		}
	}
	l := material.Label(th.M, unit.Sp(13), u.drag.kind.Title())
	l.Color = th.Text
	m := op.Record(gtx.Ops)
	lg := gtx
	lg.Constraints.Min = image.Point{}
	dims := l.Layout(lg)
	call := m.Stop()
	box := dims.Size.Add(image.Pt(gtx.Dp(16), gtx.Dp(8)))
	p := u.drag.at.Round().Add(image.Pt(gtx.Dp(12), gtx.Dp(8)))
	p.X = max(min(p.X, gtx.Constraints.Max.X-box.X), 0) // keep the label inside the dock
	p.Y = max(min(p.Y, gtx.Constraints.Max.Y-box.Y), 0)
	bg := image.Rectangle{Min: p, Max: p.Add(box)}
	fillRect(gtx.Ops, bg, th.Divider)
	off := op.Offset(p.Add(image.Pt(gtx.Dp(8), gtx.Dp(4)))).Push(gtx.Ops)
	call.Add(gtx.Ops)
	off.Pop()
}
