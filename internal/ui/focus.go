package ui

import (
	"image"
)

// Keyboard focus between panes (D69): one visible pane has focus, shown by a ring; F6 and
// Shift+F6 move it between panes, Ctrl+Tab and Ctrl+Shift+Tab between the tabs of its stack.
// Keys that belong to a pane (the arrows) go to the focused one. Docking moves are commands.

// focused returns the focused pane, moving focus to the first visible pane if the focused one
// is closed or hidden behind another tab.
func (v *View) focused() PaneKind {
	vis := v.dock.Root.visible()
	for _, k := range vis {
		if k == v.focus {
			return k
		}
	}
	if s := v.dock.Root.stackOf(v.focus); s != nil {
		// Still open, behind another tab: focus follows the stack's active tab.
		v.focus = s.Tabs[s.Active]
		return v.focus
	}
	if len(vis) == 0 {
		v.focus = ""
	} else {
		v.focus = vis[0]
	}
	return v.focus
}

func (v *View) hasFocus(k PaneKind) bool { return v.focused() == k }

// cyclePane moves focus to the next (+1) or previous (−1) visible pane in reading order.
func (v *View) cyclePane(dir int) {
	vis := v.dock.Root.visible()
	if len(vis) == 0 {
		return
	}
	cur := v.focused()
	for i, k := range vis {
		if k == cur {
			v.focus = vis[(i+dir+len(vis))%len(vis)]
			return
		}
	}
}

// cycleTab shows the next or previous tab of the focused pane's stack and focuses it.
func (v *View) cycleTab(dir int) {
	s := v.dock.Root.stackOf(v.focused())
	if s == nil {
		return
	}
	s.Active = (s.Active + dir + len(s.Tabs)) % len(s.Tabs)
	v.focus = s.Tabs[s.Active]
}

func (v *View) closeFocused() {
	if k := v.focused(); k != "" {
		v.dock.Close(k)
		v.focused()
	}
}

// moveFocused moves the focused pane one step towards side z: into the nearest stack on that
// side, as a tab; or, if there is none, into a new stack split off that side of its own stack.
// The geometry is the last frame's.
func (v *View) moveFocused(z Zone) {
	k := v.focused()
	from := v.dock.Root.stackOf(k)
	if from == nil {
		return
	}
	var fr image.Rectangle
	for _, s := range v.dockUI.stacks {
		if s.node == from {
			fr = s.r
		}
	}
	var best *dockNode
	bestDist := 1 << 30
	for _, s := range v.dockUI.stacks {
		if s.node == from {
			continue
		}
		r := s.r
		var dist int
		switch z {
		case ZoneLeft:
			dist = fr.Min.X - r.Max.X
		case ZoneRight:
			dist = r.Min.X - fr.Max.X
		case ZoneTop:
			dist = fr.Min.Y - r.Max.Y
		case ZoneBottom:
			dist = r.Min.Y - fr.Max.Y
		}
		overlap := (z == ZoneLeft || z == ZoneRight) && r.Min.Y < fr.Max.Y && r.Max.Y > fr.Min.Y ||
			(z == ZoneTop || z == ZoneBottom) && r.Min.X < fr.Max.X && r.Max.X > fr.Min.X
		if overlap && dist >= 0 && dist < bestDist {
			best, bestDist = s.node, dist
		}
	}
	if best != nil {
		v.dock.Move(k, best, ZoneCentre)
	} else {
		v.dock.Move(k, from, z)
	}
	v.focus = k
}

// moveFocusedToNextStack moves the focused pane into the next stack in reading order.
func (v *View) moveFocusedToNextStack() {
	k := v.focused()
	st := v.dock.Root.stacks(nil)
	for i, s := range st {
		if v.dock.Root.stackOf(k) == s && len(st) > 1 {
			v.dock.Move(k, st[(i+1)%len(st)], ZoneCentre)
			v.focus = k
			return
		}
	}
}

// resizeFocused grows (+1) or shrinks (−1) the focused pane by 5 % of its innermost split.
func (v *View) resizeFocused(dir int) {
	s := v.dock.Root.stackOf(v.focused())
	if s == nil {
		return
	}
	var parent *dockNode
	var walk func(n *dockNode) bool
	walk = func(n *dockNode) bool {
		if n == nil || !n.isSplit() {
			return n == s
		}
		if walk(n.A) || walk(n.B) {
			if parent == nil {
				parent = n
			}
			return true
		}
		return false
	}
	walk(v.dock.Root)
	if parent == nil {
		return
	}
	d := 0.05 * float32(dir)
	if parent.B.stackOf(v.focused()) != nil {
		d = -d // the pane is on B's side: growing it moves the split towards A
	}
	parent.Frac = min(max(parent.Frac+d, minFrac), maxFrac)
}
