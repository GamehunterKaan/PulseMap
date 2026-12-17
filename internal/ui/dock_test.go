package ui

import (
	"fmt"
	"strings"
	"testing"
)

// str writes a tree compactly: rows(a / b), columns(a | b), stacks as [graph* matrix] with the
// active tab starred.
func str(n *dockNode) string {
	if n == nil {
		return "empty"
	}
	if n.isSplit() {
		sep := " | "
		if n.Axis == SplitRows {
			sep = " / "
		}
		return fmt.Sprintf("%s(%s%s%s)", n.Axis, str(n.A), sep, str(n.B))
	}
	var b strings.Builder
	b.WriteByte('[')
	for i, t := range n.Tabs {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(string(t))
		if i == n.Active {
			b.WriteByte('*')
		}
	}
	b.WriteByte(']')
	return b.String()
}

// D121's default layout, with Findings above Details (D198).
const defaultStr = "rows(columns([graph* matrix lanes flows] | rows([findings*] / [details*])) / [timeline*])"

// twoStacks is M1's two-stack layout, which the operation tests start from.
const twoStacksStr = "rows([graph* matrix lanes] / [timeline* flows details])"

func twoStacks() *Dock {
	return &Dock{Root: &dockNode{Axis: SplitRows, Frac: 0.72,
		A: &dockNode{Tabs: []PaneKind{PaneGraph, PaneMatrix, PaneLanes}},
		B: &dockNode{Tabs: []PaneKind{PaneTimeline, PaneFlows, PaneDetails}},
	}}
}

func TestDockDefault(t *testing.T) {
	d := newDock()
	if got := str(d.Root); got != defaultStr {
		t.Fatal(got)
	}
	for _, k := range paneKinds {
		if d.Open(k) != (k != PaneSettings) { // the settings open by hand only (D172)
			t.Errorf("%s open %v in the default layout", k, d.Open(k))
		}
	}
	if got := fmt.Sprint(d.Root.visible()); got != "[graph findings details timeline]" {
		t.Fatal(got)
	}
}

func TestDockMove(t *testing.T) {
	top := func(d *Dock) *dockNode { return d.Root.A }
	bottom := func(d *Dock) *dockNode { return d.Root.B }
	cases := []struct {
		name   string
		kind   PaneKind
		target func(*Dock) *dockNode
		zone   Zone
		want   string
	}{
		{"tab to another stack", PaneMatrix, bottom, ZoneCentre,
			"rows([graph* lanes] / [timeline flows details matrix*])"},
		{"active tab leaves: neighbour becomes active", PaneGraph, bottom, ZoneCentre,
			"rows([matrix* lanes] / [timeline flows details graph*])"},
		{"own centre is a no-op", PaneGraph, top, ZoneCentre, twoStacksStr},
		{"split own stack to the right", PaneLanes, top, ZoneRight,
			"rows(columns([graph* matrix] | [lanes*]) / [timeline* flows details])"},
		{"split another stack to the left", PaneGraph, bottom, ZoneLeft,
			"rows([matrix* lanes] / columns([graph*] | [timeline* flows details]))"},
		{"top and bottom", PaneDetails, top, ZoneTop,
			"rows(rows([details*] / [graph* matrix lanes]) / [timeline* flows])"},
		{"bottom", PaneDetails, top, ZoneBottom,
			"rows(rows([graph* matrix lanes] / [details*]) / [timeline* flows])"},
		{"no zone", PaneGraph, bottom, ZoneNone, twoStacksStr},
		{"no target", PaneGraph, func(*Dock) *dockNode { return nil }, ZoneCentre, twoStacksStr},
		{"a split is not a target", PaneGraph, func(d *Dock) *dockNode { return d.Root }, ZoneLeft, twoStacksStr},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := twoStacks()
			d.Move(c.kind, c.target(d), c.zone)
			if got := str(d.Root); got != c.want {
				t.Fatalf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

// Moving the last pane out of a stack collapses the stack and its split.
func TestDockMoveCollapses(t *testing.T) {
	d := twoStacks()
	d.Move(PaneLanes, d.Root.A, ZoneRight) // rows(columns([graph matrix] | [lanes]) / ...)
	lanes := d.Root.stackOf(PaneLanes)
	if len(lanes.Tabs) != 1 {
		t.Fatal(str(d.Root))
	}
	d.Move(PaneLanes, lanes, ZoneLeft) // the only pane onto its own edge: no-op
	if got := str(d.Root); got != "rows(columns([graph* matrix] | [lanes*]) / [timeline* flows details])" {
		t.Fatal(got)
	}
	d.Move(PaneLanes, d.Root.B, ZoneCentre)
	if got := str(d.Root); got != "rows([graph* matrix] / [timeline flows details lanes*])" {
		t.Fatal(got)
	}
}

func TestDockCloseAndReopen(t *testing.T) {
	d := twoStacks()
	for _, k := range []PaneKind{PaneGraph, PaneMatrix, PaneLanes} {
		d.Close(k)
	}
	if got := str(d.Root); got != "[timeline* flows details]" {
		t.Fatal(got)
	}
	if d.Open(PaneGraph) {
		t.Fatal("closed pane still open")
	}
	// Reopening goes beside its default stack-mates if any is open (Flows, for the Graph).
	d.Show(PaneGraph)
	if got := str(d.Root); got != "[timeline flows details graph*]" {
		t.Fatal(got)
	}
	d.Close(PaneFlows)
	d.Show(PaneMatrix) // beside the Graph now
	if got := str(d.Root); got != "[timeline details graph matrix*]" {
		t.Fatal(got)
	}
	d.Show(PaneTimeline) // open already: just becomes active
	if got := str(d.Root); got != "[timeline* details graph matrix]" {
		t.Fatal(got)
	}
	for _, k := range paneKinds {
		d.Close(k)
	}
	if d.Root != nil {
		t.Fatal(str(d.Root))
	}
	d.Show(PaneDetails)
	if got := str(d.Root); got != "[details*]" {
		t.Fatal(got)
	}
	d.Reset()
	if got := str(d.Root); got != defaultStr {
		t.Fatal(got)
	}

	// With no stack-mate open, a pane reopens on its default stack's side: the Timeline along
	// the bottom; Details below Findings where Findings is open, else on the right.
	d.Close(PaneTimeline)
	d.Close(PaneDetails)
	d.Show(PaneTimeline)
	if got := str(d.Root); got != "rows(columns([graph* matrix lanes flows] | [findings*]) / [timeline*])" {
		t.Fatal(got)
	}
	d.Show(PaneDetails)
	if got := str(d.Root); got != defaultStr {
		t.Fatal(got)
	}
	d.Close(PaneFindings)
	d.Close(PaneDetails)
	d.Show(PaneDetails)
	if got := str(d.Root); got != "columns(rows([graph* matrix lanes flows] / [timeline*]) | [details*])" || d.Root.Frac != 0.75 {
		t.Fatalf("%s at %v", got, d.Root.Frac)
	}
	d.Root = &dockNode{Tabs: []PaneKind{PaneTimeline}}
	d.Show(PaneGraph)
	if got := str(d.Root); got != "columns([graph*] | [timeline*])" || d.Root.Frac != 0.75 {
		t.Fatalf("%s at %v", got, d.Root.Frac)
	}
}

// A layout saved before Findings existed gets it where D198 puts it: above Details, 60/40, where
// Details is open; on the right otherwise.
func TestDockPlaceFindings(t *testing.T) {
	m2 := func() *Dock {
		return &Dock{Root: &dockNode{Axis: SplitRows, Frac: 0.75,
			A: &dockNode{Axis: SplitColumns, Frac: 0.75,
				A: &dockNode{Tabs: []PaneKind{PaneGraph, PaneMatrix, PaneLanes, PaneFlows}},
				B: &dockNode{Tabs: []PaneKind{PaneDetails}},
			},
			B: &dockNode{Tabs: []PaneKind{PaneTimeline}},
		}}
	}
	d := m2()
	d.place(PaneFindings)
	if got := str(d.Root); got != defaultStr {
		t.Fatal(got)
	}
	if f := d.Root.A.B.Frac; f != 0.6 {
		t.Fatal(f)
	}

	d = &Dock{Root: &dockNode{Axis: SplitRows, Frac: 0.6,
		A: &dockNode{Tabs: []PaneKind{PaneGraph}},
		B: &dockNode{Tabs: []PaneKind{PaneTimeline, PaneDetails, PaneFlows}, Active: 1},
	}}
	d.place(PaneFindings) // Details shares a stack: Findings takes the right column instead
	if got := str(d.Root); got != "columns(rows([graph*] / [timeline details* flows]) | [findings*])" {
		t.Fatal(got)
	}

	d = m2()
	d.Close(PaneDetails)
	d.place(PaneFindings)
	if got := str(d.Root); got != "columns(rows([graph* matrix lanes flows] / [timeline*]) | [findings*])" || d.Root.Frac != 0.75 {
		t.Fatalf("%s at %v", got, d.Root.Frac)
	}
}

// Every move keeps exactly one of each open pane and no empty stack.
func TestDockMoveInvariants(t *testing.T) {
	d := newDock()
	zones := []Zone{ZoneCentre, ZoneLeft, ZoneRight, ZoneTop, ZoneBottom}
	for i := 0; i < 500; i++ {
		k := paneKinds[i%len(paneKinds)]
		st := d.Root.stacks(nil)
		d.Move(k, st[(i*7)%len(st)], zones[(i*3)%len(zones)])
		seen := map[PaneKind]int{}
		for _, s := range d.Root.stacks(nil) {
			if len(s.Tabs) == 0 || s.Active < 0 || s.Active >= len(s.Tabs) {
				t.Fatalf("step %d: bad stack in %s", i, str(d.Root))
			}
			for _, t := range s.Tabs {
				seen[t]++
			}
		}
		for _, k := range paneKinds {
			if want := 1 - boolInt(k == PaneSettings); seen[k] != want {
				t.Fatalf("step %d: %s appears %d times in %s", i, k, seen[k], str(d.Root))
			}
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
