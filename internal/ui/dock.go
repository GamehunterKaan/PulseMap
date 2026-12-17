package ui

// The dock is the layout's model (D7, D40): a tree of splits with a tab stack at each leaf, one
// pane of each kind. It holds no Gio state, so its operations are tested on their own; dockui.go
// draws it and turns pointer drags into these operations.

import "slices"

// PaneKind names a pane. The strings are stored in layout.json, so they never change.
type PaneKind string

const (
	PaneGraph    PaneKind = "graph"
	PaneTimeline PaneKind = "timeline"
	PaneMatrix   PaneKind = "matrix"
	PaneLanes    PaneKind = "lanes"
	PaneFlows    PaneKind = "flows"
	PaneDetails  PaneKind = "details"
	PaneFindings PaneKind = "findings"
	PaneSettings PaneKind = "settings" // detection settings: opened by hand, never by a layout (D172)
)

// paneKinds is every kind, in the order the command list shows them.
var paneKinds = []PaneKind{PaneGraph, PaneTimeline, PaneMatrix, PaneLanes, PaneFlows, PaneDetails, PaneFindings, PaneSettings}

func (k PaneKind) Title() string {
	switch k {
	case PaneGraph:
		return "Graph"
	case PaneTimeline:
		return "Timeline"
	case PaneMatrix:
		return "Matrix"
	case PaneLanes:
		return "Lanes"
	case PaneFlows:
		return "Flows"
	case PaneDetails:
		return "Details"
	case PaneFindings:
		return "Findings"
	case PaneSettings:
		return "Detection settings"
	}
	return string(k)
}

func knownKind(k PaneKind) bool {
	for _, x := range paneKinds {
		if x == k {
			return true
		}
	}
	return false
}

// Axis is the direction a split divides its space in.
type Axis string

const (
	SplitColumns Axis = "columns" // A left of B
	SplitRows    Axis = "rows"    // A above B
)

// dockNode is either a split (Axis set, A and B both non-nil) or a tab stack (Tabs). The JSON
// field names are layout.json's.
type dockNode struct {
	Axis   Axis       `json:"split,omitempty"`
	Frac   float32    `json:"frac,omitempty"` // A's share of the space
	A      *dockNode  `json:"a,omitempty"`
	B      *dockNode  `json:"b,omitempty"`
	Tabs   []PaneKind `json:"tabs,omitempty"`
	Active int        `json:"active,omitempty"`
}

func (n *dockNode) isSplit() bool { return n.Axis != "" }

// Zone is where a dragged tab is dropped on a stack.
type Zone int

const (
	ZoneNone Zone = iota
	ZoneCentre
	ZoneLeft
	ZoneRight
	ZoneTop
	ZoneBottom
)

// Split fractions are kept inside these bounds so no pane is dragged to nothing.
const minFrac, maxFrac = 0.1, 0.9

// defaultDock is the layout "Reset layout" restores (D121, D198): the Graph, Matrix, Lanes and
// Flows as tabs in the main stack, Findings above Details in a column on its right, and the
// Timeline alone along the bottom.
func defaultDock() *dockNode {
	return &dockNode{Axis: SplitRows, Frac: 0.75,
		A: &dockNode{Axis: SplitColumns, Frac: 0.75,
			A: &dockNode{Tabs: []PaneKind{PaneGraph, PaneMatrix, PaneLanes, PaneFlows}},
			B: &dockNode{Axis: SplitRows, Frac: 0.6,
				A: &dockNode{Tabs: []PaneKind{PaneFindings}},
				B: &dockNode{Tabs: []PaneKind{PaneDetails}},
			},
		},
		B: &dockNode{Tabs: []PaneKind{PaneTimeline}},
	}
}

// stackOf returns the stack holding k, or nil.
func (n *dockNode) stackOf(k PaneKind) *dockNode {
	if n == nil {
		return nil
	}
	if n.isSplit() {
		if s := n.A.stackOf(k); s != nil {
			return s
		}
		return n.B.stackOf(k)
	}
	for _, t := range n.Tabs {
		if t == k {
			return n
		}
	}
	return nil
}

// stacks returns every stack, in reading order (A before B).
func (n *dockNode) stacks(out []*dockNode) []*dockNode {
	if n == nil {
		return out
	}
	if n.isSplit() {
		return n.B.stacks(n.A.stacks(out))
	}
	return append(out, n)
}

// visible returns the active pane of every stack, in reading order.
func (n *dockNode) visible() []PaneKind {
	var out []PaneKind
	for _, s := range n.stacks(nil) {
		if len(s.Tabs) > 0 {
			out = append(out, s.Tabs[s.Active])
		}
	}
	return out
}

// remove takes k out of whichever stack holds it, except skip.
func (n *dockNode) remove(k PaneKind, skip *dockNode) {
	for _, s := range n.stacks(nil) {
		if s == skip {
			continue
		}
		for i, t := range s.Tabs {
			if t != k {
				continue
			}
			s.Tabs = append(s.Tabs[:i:i], s.Tabs[i+1:]...)
			if s.Active > i || s.Active >= len(s.Tabs) {
				s.Active = max(s.Active-1, 0)
			}
			return
		}
	}
}

// normalize removes empty stacks, replacing a split that lost a side by its other side. The
// result is nil when no pane is left.
func (n *dockNode) normalize() *dockNode {
	if n == nil {
		return nil
	}
	if !n.isSplit() {
		if len(n.Tabs) == 0 {
			return nil
		}
		n.Active = min(max(n.Active, 0), len(n.Tabs)-1)
		return n
	}
	n.A, n.B = n.A.normalize(), n.B.normalize()
	switch {
	case n.A == nil:
		return n.B
	case n.B == nil:
		return n.A
	}
	n.Frac = min(max(n.Frac, minFrac), maxFrac)
	return n
}

// Dock is the layout's tree plus the operations the UI and the command list run on it.
type Dock struct {
	Root *dockNode // nil when every pane is closed
}

func newDock() *Dock { return &Dock{Root: defaultDock()} }

// Open reports whether k is in the layout (closed panes are not).
func (d *Dock) Open(k PaneKind) bool { return d.Root.stackOf(k) != nil }

// Show makes k the active tab of its stack, reopening it if it was closed.
func (d *Dock) Show(k PaneKind) {
	if !d.Open(k) {
		d.place(k)
	}
	s := d.Root.stackOf(k)
	for i, t := range s.Tabs {
		if t == k {
			s.Active = i
		}
	}
}

// Close removes k from the layout.
func (d *Dock) Close(k PaneKind) {
	d.Root.remove(k, nil)
	d.Root = d.Root.normalize()
}

// Move puts k on target at zone: as a tab (centre) or in a new stack beside target. Dropping a
// pane on its own stack's centre, or the only pane of a stack on its own edge, changes nothing.
func (d *Dock) Move(k PaneKind, target *dockNode, z Zone) {
	from := d.Root.stackOf(k)
	if from == nil || target == nil || target.isSplit() || z == ZoneNone {
		return
	}
	if from == target && (z == ZoneCentre || len(from.Tabs) == 1) {
		return
	}
	dest := target
	if z != ZoneCentre {
		// target becomes a split of a new stack and target's old contents.
		old := &dockNode{Tabs: target.Tabs, Active: target.Active}
		dest = &dockNode{}
		*target = dockNode{Frac: 0.5}
		switch z {
		case ZoneLeft:
			target.Axis, target.A, target.B = SplitColumns, dest, old
		case ZoneRight:
			target.Axis, target.A, target.B = SplitColumns, old, dest
		case ZoneTop:
			target.Axis, target.A, target.B = SplitRows, dest, old
		case ZoneBottom:
			target.Axis, target.A, target.B = SplitRows, old, dest
		}
	}
	d.Root.remove(k, dest)
	dest.Tabs = append(dest.Tabs, k)
	dest.Active = len(dest.Tabs) - 1
	d.Root = d.Root.normalize()
}

// place adds a closed or unknown-to-the-file pane at its default place: as a tab beside the panes
// it shares a stack with in the default layout, else in a new stack to the right of everything.
// Reopening, "Reset layout" and loading an older layout.json all go through here (D68).
func (d *Dock) place(k PaneKind) {
	if d.Open(k) {
		return
	}
	if d.Root == nil {
		d.Root = &dockNode{Tabs: []PaneKind{k}}
		return
	}
	def := defaultDock()
	if k == PaneSettings { // no home of its own: tabbed with Findings, else Details, else the Graph (D207)
		for _, mate := range []PaneKind{PaneFindings, PaneDetails, PaneGraph} {
			if s := d.Root.stackOf(mate); s != nil {
				s.Tabs = append(s.Tabs, k)
				s.Active = len(s.Tabs) - 1
				return
			}
		}
	}
	if home := def.stackOf(k); home != nil {
		for _, mate := range home.Tabs {
			if s := d.Root.stackOf(mate); s != nil {
				s.Tabs = append(s.Tabs, k)
				s.Active = len(s.Tabs) - 1
				return
			}
		}
	}
	// No stack-mate is open: a new stack on the side its default stack has (the Timeline along
	// the bottom, Details on the right), with that stack's share.
	p := def.parentOf(k)
	if p != nil {
		// A default stack split off a single other stack (Findings above Details) splits that
		// stack where it stands alone, so it doesn't take a share of the whole window.
		// Otherwise the pair is placed as one, as its parent's side.
		other := p.B
		if p.B.stackOf(k) != nil {
			other = p.A
		}
		if !other.isSplit() {
			if s := d.Root.stackOf(other.Tabs[0]); s != nil && onlyOf(s.Tabs, other.Tabs) {
				old := &dockNode{Tabs: s.Tabs, Active: s.Active}
				*s = *splitBeside(p, k, old)
				return
			}
			if gp := def.parentOfNode(p); gp != nil {
				p = gp
			}
		}
	}
	split := &dockNode{Axis: SplitColumns, Frac: 0.75, A: d.Root, B: &dockNode{Tabs: []PaneKind{k}}}
	if p != nil {
		split = splitBeside(p, k, d.Root)
	}
	d.Root = split
}

// splitBeside makes a split shaped as the default split p, with a new stack of k on the side p
// holds it and rest on the other.
func splitBeside(p *dockNode, k PaneKind, rest *dockNode) *dockNode {
	s := &dockNode{Axis: p.Axis, Frac: p.Frac, A: rest, B: &dockNode{Tabs: []PaneKind{k}}}
	if p.A.stackOf(k) != nil {
		s.A, s.B = s.B, s.A
	}
	return s
}

// onlyOf reports whether every tab is one of these.
func onlyOf(tabs, these []PaneKind) bool {
	for _, t := range tabs {
		if !slices.Contains(these, t) {
			return false
		}
	}
	return true
}

// parentOfNode returns the split whose A or B is c, or nil.
func (n *dockNode) parentOfNode(c *dockNode) *dockNode {
	if n == nil || !n.isSplit() {
		return nil
	}
	if n.A == c || n.B == c {
		return n
	}
	if p := n.A.parentOfNode(c); p != nil {
		return p
	}
	return n.B.parentOfNode(c)
}

// parentOf returns the split whose A or B is the stack holding k, or nil.
func (n *dockNode) parentOf(k PaneKind) *dockNode {
	if n == nil || !n.isSplit() {
		return nil
	}
	for _, c := range []*dockNode{n.A, n.B} {
		if !c.isSplit() && c.stackOf(k) != nil {
			return n
		}
		if p := c.parentOf(k); p != nil {
			return p
		}
	}
	return nil
}

// Reset restores the default layout.
func (d *Dock) Reset() { d.Root = defaultDock() }
