package ui

import (
	"cmp"
	"fmt"
	"image"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget/material"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Graph is the Graph pane (SPEC §6; D70–D72, D74): endpoints as nodes, conversations as edges,
// packets as pulses travelling along them while the playhead passes. The layout runs on its own
// goroutine; every endpoint is drawn, folded into subnets to fit at most drawnMost nodes (D140).
type Graph struct {
	wake   func()        // asks for a frame; the layout and the counting goroutines call it
	s      *shared       // the selection a click changes and the highlight shows; nil in some tests
	worker *layoutWorker // started on the first frame; nil after stop
	still  *forceLayout  // tests only: counting and layout run on the frame goroutine, settled
	small  bool          // the pane said it is too small, last frame

	// What is drawn: counted off the frame when the index grows, at most twice a second while
	// indexing, as copying and sorting the tables of a large capture takes longer than a frame.
	*graphData
	counting   bool
	winSeen    engine.Window // the window last asked for, and since when
	winAt      time.Time
	ring       pulseRing
	counted    chan *graphData
	countAt    time.Time
	sentAspect float32

	// Where the nodes are. shown eases towards the published positions, so groups that merge or
	// are repacked move rather than jump (D71).
	snap    *layoutSnap
	target  []f32.Point // the snapshot's positions by endpoint ID, valid where inSnap
	inSnap  []bool
	shown   []f32.Point // world, by endpoint ID
	placed  []bool
	shownAt time.Time

	// The view: the world point at the pane's centre and pixels per world unit.
	centre   f32.Point
	scale    float32
	fitScale float32 // the scale that fits every drawn endpoint: zoom is scale / fitScale
	hasView  bool
	manual   bool // panned or zoomed: the view stops fitting until "Fit to view"
	size     image.Point
	dp       float32 // pixels per dp, last frame

	cut    *graphCut   // the folding drawn at this zoom (D140)
	pos    []f32.Point // world, by node of cut: eased towards the centre of its fine nodes
	posSet []bool
	ctrSum []f32.Point
	ctrN   []int32
	near   []float32 // by node: the distance to the nearest drawn node, in pixels

	opened    []netip.Prefix // the subnets the user opened, in order (D142)
	openGen   int
	tpAt      []uint32 // by node of the tree: tpFrame when tpPos was worked out
	tpPos     []f32.Point
	tpOK      []bool
	tpFrame   uint32
	openSet   map[netip.Prefix]bool // the last folding's open subnets, which the view changes (D143)
	tvSum     []f32.Point           // by node of the tree, while folding for the view: see viewTree
	tvN       []int32
	tvOn      []bool
	tvReach   []bool
	lastPress time.Duration // the last press's time, for double-clicks
	endAt     time.Time     // when the playhead was first seen at the capture's end, for pulseClock

	fitData *graphData // the folding the fitted view shows: fine node → its node
	fitRoom int
	fitTo   []int32
	fitN    int
	pkMost  int64       // packets in fitData's view: no window's legend count is larger
	legSize image.Point // the room kept for the legend this frame, zero when it's left out (D214)

	dragging  bool
	last      f32.Point
	hovering  bool
	hover     f32.Point
	pressAt   f32.Point // where the button went down: a release near it is a click
	pressMods key.Modifiers
	moved     bool

	// scratch, reused every frame
	gen       uint32      // this frame's number: marks visGen and active
	scr       []f32.Point // screen position by node of cut, valid where visible
	visGen    []uint32    // by node: gen when on screen this frame
	radius    []float32   // by node
	active    []uint32    // by index in cut.edges: gen while carrying pulses
	edgePk    []int64     // by index in cut.edges: packets in the pulse window, when active
	nodeStr   []strength  // by node: the strongest of its endpoints' selection strengths
	rings     findingRings
	edgeStr   []strength // by edge: the strongest of its conversations'
	busy      []int32    // the edges carrying pulses this frame, busiest first once sorted
	pulses    [4][]f32.Point
	legend    [4]int64
	flying    []pulse // the pulses in the pane this frame, before sampling
	segs      [3][]f32.Point
	pieces    [3][]f32.Point // segs cut into pieces of at most edgePiece, as drawn (#23)
	segActive []f32.Point
	ctrs      []f32.Point
	rads      []float32
	restCtrs  []f32.Point // the subnets' rests drawn this frame (D145)
	restRads  []float32
	labels    []image.Rectangle // placed this frame: the legend, the note, subnet names, then address labels
	subLabels []subnetLabel     // subnet names placed this frame, for a click to select their endpoints
	subN      []int32           // by subnet: nodes shown this frame
	subMin    []f32.Point       // by subnet: its shaded area's bounds
	subMax    []f32.Point
	subOrder  []int32 // the shaded subnets, the most endpoints first
	reach     []float32
	links     [][2]int32 // scratch for a subnet's area: the bands between its discs
	linkW     []float32
	inTree    []bool
	best      []float32
	from      []int32
	nodeRects []image.Rectangle
	inked     edgeGrid // which cells of the pane edges cross, for labels to keep off

	// Still frames (#6): kept while the nodes are drawn where and as the last frame drew them.
	vis        []bool    // by node: visible this frame
	unmoved    bool      // the nodes are drawn where and as last frame: see Layout
	kept       bool      // unmoved, or every node moved alike (a pan): the layers below are drawn again
	shift      f32.Point // how far every node moved since the layers were recorded
	stillCut   *graphCut
	stillDp    float32
	stillSize  image.Point
	stillPal   Palette
	stillPiece float32
	stillScr   []f32.Point
	stillVis   []bool
	shadeLayer stillLayer             // the subnets' areas
	dimInked   edgeGrid               // the dim edges' cells, kept while the nodes don't move
	labelSz    map[string]image.Point // address labels' sizes, by name
	labelSzFor labelSzKey
	edgeLayers [3]stillLayer // the dim edges, by tier
	ringLayer  stillLayer    // the nodes' rings and the rests' discs
	discLayer  stillLayer    // the nodes' discs inside them and the rests' dots

	labelOrder []int32 // the nodes in the order their labels are placed
}

// graphData is one count of what the Graph draws. It is never changed once counted.
type graphData struct {
	view      *engine.View  // the view counted: the capture's own or the filtered one
	changes   uint64        // the index's change count when counted
	win       engine.Window // the window ranked
	winPk     []int64       // by endpoint ID: packets sent and received in win
	done      bool          // indexing had ended
	eps       []engine.Endpoint
	convs     []engine.Conversation
	epBytes   []int64 // over the whole capture in the view, by endpoint ID
	epPackets []int64
	convBytes []int64 // by conversation ID
	convPacks []int64
	// Subnet folding (D140): every endpoint with packets in the view folds into subnets as the
	// room asks. The finest folding drawn, for drawnMost nodes, is the one laid out; a coarser one
	// for less room draws each node at the centre of the fine nodes it holds, so zooming never
	// moves a node it doesn't fold or unfold (D84(4)).
	order     *foldOrder
	fine      *folding    // cut(drawnMost): the nodes laid out, busiest first
	fineRep   []int32     // by fine node: its first member, the ID the layout knows it by
	fineEdges []graphEdge // conversations summed between two fine nodes: the layout's edges
	rankOf    []int32     // by node of order's tree: its place among its parent's parts, busiest 0
	fineAt    []int32     // by node of order's tree: its index in fine, or -1
	coarse    []bool      // by node of order's tree: a fine node or above one
	treeAt    map[netip.Prefix]int32
	layout    layoutGraph
}

// graphEdge is conversations summed between two nodes: over the capture in the view.
type graphEdge struct {
	a, b           int32 // node indices, a < b
	packets, bytes int64
	convs          int32
	tier           uint8 // brighter and wider with traffic (D82)
}

// drawnMost is how many nodes are drawn at most (D71, D44, D140; spike S13). Tests lower it.
var drawnMost = 500

// edgePiece is the longest piece, in pixels, a dim edge is drawn in (#23). Gio fills each side
// of a path over the box from that side down to its contour's lowest point, so a long diagonal
// edge drawn whole costs its bounding box on the GPU; pieces cost that over their number and
// draw the same pixels. 128 was the fastest on net-large. A test sets 0 to draw edges whole.
var edgePiece float32 = 128

const (
	maxPulses    = 2000 // per frame; more are sampled (D44, SPEC §6)
	pulseRadius  = 3.5  // dp (D74)
	labelMost    = 200  // address labels per frame, busiest first, where they fit
	refreshEvery = 500 * time.Millisecond
	windowSettle = 250 * time.Millisecond // a new window is ranked once it has been still this long (D85)
	easeTime     = 0.12                   // seconds: how fast shown positions and the fitted view follow
	minScale     = 0.2                    // dp per world unit
	maxScale     = 400
	maxFitScale  = 60 // a small graph isn't blown up to fill the pane
	zoomStep     = 1.25
)

// graphLook holds the Graph's tunable look (D77–D84), in one place so variants can be rendered
// for the product owner (D80, D83). Density is D81's pick, structure D84's (variant 2).
type graphLook struct {
	minSep     float32 // world units the layout keeps between two quiet nodes (D78); an edge is about 1
	cellDp     float32 // pane room per endpoint shown at the fitted view: the readable limit (D77)
	fill       float32 // a node's diameter as a share of its room on screen, so nodes never overlap
	sizeMinDp  float32 // node radius for the quietest shown endpoint, room allowing
	sizeMaxDp  float32 // and for the busiest
	hub        float32 // the busiest endpoint's room as a multiple of minSep; 1: all alike (D83)
	pull       float32 // how strongly the layout pulls endpoints of one subnet together (D83)
	soften     float32 // how much weaker a hub's edges pull in the layout, 0 to 1 (D83)
	edgeDim    float32 // every edge's alpha as a share of its tier's (D82)
	fade       float32 // how fast edges fade further as they cover more of the pane (D82)
	fadeFloor  float32 // the faintest an edge gets, as a share of its tier's alpha
	brightMost int     // edges with the most packets in the pulse window drawn bright (D82)
	shadeReach float32 // a node's part of its subnet's area reaches this share of the way to its nearest same-subnet neighbour (D84)
	shadeMaxDp float32 // but no further than this past the node
	shadeMin   int     // shown endpoints a subnet needs to be shaded and labelled
	haloRoom   float32 // a pulse halo's radius at most this share of minSep on screen (D84)
	haloFade   float32 // how fast halos fade as they cover more of the pane (D84)
	labelPad   float32 // dp of clear space a label keeps around it (D78)
	edgeFree   bool    // labels keep off edges too, not only nodes, labels and boxes
}

var look = graphLook{minSep: 1, cellDp: 64, fill: 0.7, sizeMinDp: 3, sizeMaxDp: 22, hub: 3, pull: 1, soften: 1,
	edgeDim: 0.6, fade: 3, fadeFloor: 0.2, brightMost: 12, shadeReach: 0.6, shadeMaxDp: 40, shadeMin: 3, haloRoom: 0.35,
	haloFade: 2, labelPad: 2, edgeFree: true}

// pulseShape is each protocol's second cue besides colour (D72, D74), indexed by engine.Proto.
var pulseShape = [4]shape{engine.ProtoOther: shapeTriangle, engine.ProtoTCP: shapeCircle, engine.ProtoUDP: shapeSquare, engine.ProtoICMP: shapeDiamond}

// legendOrder lists the protocols as the legend shows them.
var legendOrder = [4]engine.Proto{engine.ProtoTCP, engine.ProtoUDP, engine.ProtoICMP, engine.ProtoOther}

var protoName = [4]string{engine.ProtoOther: "Other", engine.ProtoTCP: "TCP", engine.ProtoUDP: "UDP", engine.ProtoICMP: "ICMP"}

// settle makes counting and the layout run on the frame goroutine and settle before each frame,
// so a test's picture doesn't depend on timing.
func (g *Graph) settle(c *engine.Capture) {
	g.stop()
	g.still = &forceLayout{aspect: 1.6}
	g.graphData, g.counting = nil, false
	g.refresh(c.View, c.Span(), time.Time{})
}

// stop ends the layout goroutine; the capture is being replaced or the window closed. A count
// still running finishes on its own and is dropped.
func (g *Graph) stop() {
	if g.worker != nil {
		g.worker.stop()
		g.worker = nil
	}
}

// refresh takes a finished count, and starts a new one when the index has grown.
// refresh counts the tables again, off the frame, when the view is another (a filter applied or
// cleared: at once), when the index has changed (at most every refreshEvery while indexing) or
// when the window has changed and then held still for windowSettle (D85). It reports whether a
// window change is still settling.
func (g *Graph) refresh(v *engine.View, win engine.Window, now time.Time) (settling bool) {
	if g.counting {
		select {
		case d := <-g.counted:
			g.counting = false
			g.apply(d)
		default:
			return false
		}
	}
	if win != g.winSeen {
		g.winSeen, g.winAt = win, now
	}
	if g.graphData != nil && v == g.view {
		changes, done := v.Changes(), v.Progress().Done
		moved := win != g.win
		switch {
		case changes == g.changes && done == g.done && !moved:
			return false
		case !done && now.Sub(g.countAt) < refreshEvery: // while indexing the window grows with the capture
			return false
		case done && moved && now.Sub(g.winAt) < windowSettle:
			return true
		}
	}
	g.countAt = now
	if g.still != nil {
		if !v.Progress().Done { // tests: lay out only a finished count, so a picture doesn't depend on timing
			return false
		}
		g.apply(countGraph(v, drawnMost, win))
		return false
	}
	if g.counted == nil {
		g.counted = make(chan *graphData, 1)
	}
	g.counting = true
	most, out, wake := drawnMost, g.counted, g.wake
	go func() {
		out <- countGraph(v, most, win)
		if wake != nil {
			wake()
		}
	}()
	return false
}

func (g *Graph) apply(d *graphData) {
	if g.graphData != nil && g.graphData.view != d.view {
		g.manual = false // a filter set or cleared: the view fits the endpoints it now draws (#41)
	}
	g.graphData = d
	if g.still != nil {
		g.still.apply(d.layout)
		g.still.run(5000)
		g.snapStill()
	} else if g.worker != nil {
		g.worker.setGraph(d.layout)
	}
}

// countGraph copies the tables, totals traffic and chooses the `most` busiest endpoints to draw.
// It runs on its own goroutine.
// countGraph copies the tables, totals each endpoint and conversation over the capture in the
// view (for hover and edge tiers) and lays out the most busy endpoints in win: the most packets
// sent and received there (D85). Endpoints and conversations the view has no packets of (a filter
// matches none of theirs) are not drawn.
func countGraph(v *engine.View, most int, win engine.Window) *graphData {
	d := &graphData{view: v, changes: v.Changes(), done: v.Progress().Done, win: win}
	d.eps, d.convs = v.Endpoints(), v.Conversations()
	ne, nc := len(d.eps), len(d.convs)
	d.epBytes, d.epPackets = make([]int64, ne), make([]int64, ne)
	d.convBytes, d.convPacks = make([]int64, nc), make([]int64, nc)
	for _, a := range v.ConversationActivity(v.Span()) {
		if int(a.Conv) >= nc {
			continue
		}
		cv := d.convs[a.Conv]
		if int(cv.A) >= ne || int(cv.B) >= ne {
			continue
		}
		d.convBytes[a.Conv], d.convPacks[a.Conv] = a.Bytes, a.Packets
		d.epBytes[cv.A] += a.Bytes
		d.epPackets[cv.A] += a.Packets
		if cv.B != cv.A {
			d.epBytes[cv.B] += a.Bytes
			d.epPackets[cv.B] += a.Packets
		}
	}
	d.winPk = d.epPackets
	if win != v.Span() { // a narrower window: another scan
		d.winPk = make([]int64, ne)
		for _, a := range v.ConversationActivity(win) {
			if int(a.Conv) >= nc {
				continue
			}
			cv := d.convs[a.Conv]
			if int(cv.A) >= ne || int(cv.B) >= ne {
				continue
			}
			d.winPk[cv.A] += a.Packets
			if cv.B != cv.A {
				d.winPk[cv.B] += a.Packets
			}
		}
	}

	// Every endpoint with packets in the view folds, weighed by its packets in the window (D85,
	// D140); the finest folding drawn is laid out.
	weight := make([]int64, ne)
	for id := range ne {
		weight[id] = -1
		if d.epPackets[id] > 0 {
			weight[id] = d.winPk[id]
		}
	}
	d.order = foldTree(d.eps, weight)
	d.fine = d.order.cut(most)
	nf := len(d.fine.nodes)
	d.fineRep = make([]int32, nf)
	for i, n := range d.fine.nodes {
		d.fineRep[i] = n.members[0]
	}

	// The tree's nodes by prefix and their places among their parents' parts, for
	// the nodes the user opens (D142).
	nt := len(d.order.tree)
	d.rankOf, d.fineAt = make([]int32, nt), make([]int32, nt)
	d.treeAt = make(map[netip.Prefix]int32, nt)
	for i := range d.order.tree {
		d.fineAt[i] = -1
		d.treeAt[d.order.tree[i].prefix] = int32(i)
	}
	for i := range d.order.tree {
		kids := slices.Clone(d.order.tree[i].kids) // in prefix order, so ties keep it
		slices.SortStableFunc(kids, func(a, b int32) int {
			return cmp.Compare(d.order.tree[b].packets, d.order.tree[a].packets)
		})
		for r, k := range kids {
			d.rankOf[k] = int32(r)
		}
	}
	d.coarse = make([]bool, nt)
	for i, n := range d.fine.nodes {
		d.fineAt[d.treeAt[n.prefix]] = int32(i)
		for t := d.treeAt[n.prefix]; t >= 0 && !d.coarse[t]; t = d.order.tree[t].up {
			d.coarse[t] = true
		}
	}

	// Conversations summed between fine nodes: the layout's edges.
	pair := map[[2]int32]int32{}
	for i, cv := range d.convs {
		if d.convPacks[i] == 0 || cv.A == cv.B { // an endpoint with itself is not drawn
			continue
		}
		a, b := d.fine.of[cv.A], d.fine.of[cv.B]
		if a < 0 || b < 0 || a == b {
			continue
		}
		k := [2]int32{min(a, b), max(a, b)}
		e, ok := pair[k]
		if !ok {
			e = int32(len(d.fineEdges))
			pair[k] = e
			d.fineEdges = append(d.fineEdges, graphEdge{a: k[0], b: k[1]})
		}
		d.fineEdges[e].packets += d.convPacks[i]
		d.fineEdges[e].bytes += d.convBytes[i]
		d.fineEdges[e].convs++
	}

	// A node's share of the packets in the window sets its room in the layout (D83, D85).
	share := nodeShares(d.fine.nodes)
	d.layout.sep, d.layout.pull, d.layout.soften = look.minSep, look.pull, look.soften
	at := make([]int32, ne) // the layout's nodes are sorted by ID: their fine node
	for i, id := range d.fineRep {
		at[id] = int32(i)
	}
	d.layout.nodes = slices.Sorted(slices.Values(d.fineRep))
	groups := map[string]int32{}
	for _, id := range d.layout.nodes {
		i := at[id]
		d.layout.weight = append(d.layout.weight, 1+(look.hub-1)*share[i])
		k := groupName(d.fine.nodes[i], d.eps)
		g, ok := groups[k]
		if !ok {
			g = int32(len(groups))
			groups[k] = g
		}
		d.layout.group = append(d.layout.group, g)
	}
	for _, e := range d.fineEdges {
		d.layout.edges = append(d.layout.edges, [2]int32{d.fineRep[e.a], d.fineRep[e.b]})
	}
	return d
}

// nodeShares is each node's share of the packets in the window, from the busiest's (nodes are
// busiest first): the square root, so area follows packets (D83, D85); without hubs, D81's log
// scale.
func nodeShares(nodes []foldNode) []float32 {
	share := make([]float32, len(nodes))
	if len(nodes) == 0 {
		return share
	}
	peak := float64(max(nodes[0].packets, 1))
	for i, n := range nodes {
		b := float64(max(n.packets, 0))
		if look.hub > 1 {
			share[i] = float32(math.Sqrt(b / peak))
		} else {
			share[i] = float32(math.Log1p(b) / math.Log1p(peak))
		}
	}
	return share
}

// groupName is the subnet a node is shaded and pulled together with (D83, D84): an endpoint's
// /24 or /64; a folded node is a group of its own.
func groupName(n foldNode, eps []engine.Endpoint) string {
	if len(n.members) == 1 {
		return prefixOf(eps[n.members[0]].Addr)
	}
	return "folded " + n.prefix.String()
}

// nodeName is how a node is labelled: an endpoint's address, or a folded subnet's prefix and
// member count, "10.1.7.0/24 · 44" (D140(1)).
func nodeName(n foldNode, eps []engine.Endpoint) string {
	if len(n.members) == 1 {
		return eps[n.members[0]].Addr.String()
	}
	return fmt.Sprintf("%s · %d", n.prefix, len(n.members))
}

// subnet is an address's /24 (IPv4) or /64 (IPv6), the group the layout pulls together (D83).
func subnet(a netip.Addr) (k [8]byte) {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		k[0], k[1], k[2], k[7] = b[0], b[1], b[2], 4
		return k
	}
	b := a.As16()
	copy(k[:], b[:8])
	return k
}

// prefixOf names an address's subnet: its /24 or /64.
func prefixOf(a netip.Addr) string {
	a = a.Unmap()
	bits := 64
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// graphCut is the folding drawn: a cut of data's tree, the room's with the subnets the user
// opened (D140, D142). A node holds whole laid-out nodes and is drawn at their centre, or lies
// inside one and is drawn on a spiral around the node it unfolded from.
type graphCut struct {
	data     *graphData
	key      cutKey
	nodes    []foldNode  // busiest first
	tree     []int32     // by node: its node of data.order's tree, or -1 for the rest of one opened in part
	restOf   []int32     // by node: for a subnet's rest, that subnet's tree node, else -1
	restAt   []int32     // by node: for a subnet's rest, the busiest part in it, drawn where that is
	cramped  []bool      // by node: a rest holding parts left out for room (D113(3)), not only off screen
	restFine []int32     // by fine node: the rest whose busiest part holds it, or -1
	name     []string    // by node: its label
	of       []int32     // endpoint ID → node, or -1
	fineTo   []int32     // fine node → the node holding it whole, or -1 when opened past it
	edges    []graphEdge // conversations summed between nodes
	convEdge []int32     // conversation ID → index in edges, or -1 when not drawn
	inside   [][2]int64  // by node: packets and bytes of conversations within it
	share    []float32   // by node: its size (D85)
	group    []int32     // by node: its shaded subnet, or -1 for a folded node
	prefix   []string    // by group: its name, such as 10.1.7.0/24
	short    []string    // the subnets opened only in part, with how many stay folded
}

// cutKey is what a folding depends on: the count, the room, the subnets the user opened and,
// once the user has zoomed or panned, the view (D143).
type cutKey struct {
	data   *graphData
	room   int
	opened int // Graph.openGen
	manual bool
	centre f32.Point
	scale  float32
}

// opens is which subnets are open for room with the user's (tree nodes, in the order opened).
// At the fitted view: the room's, busiest first (D140). Once the user has zoomed or panned, the
// last folding's, changed by what is on screen (D143): then a part of an open subnet that is off
// screen is hidden, drawn in one node for its subnet's rest (D145). Each subnet the user opened
// and those above it are open (D142), once zoomed only while it has an endpoint on screen; while
// more than drawnMost nodes would be drawn, the quietest the user didn't open fold again. If the
// user's alone are too many, the last opened shows only its busiest parts that fit beside one
// node for the rest: part gives how many (D113(3)).
func (g *Graph) opens(room int, user []int32) (open, hide []bool, part map[int32]int) {
	o := g.order
	n := len(o.tree)
	open = make([]bool, n)
	if g.manual && g.openSet != nil {
		for p := range g.openSet { // the last folding's, by prefix, so a recount keeps it
			if t, ok := g.treeAt[p]; ok && len(o.tree[t].kids) > 0 {
				open[t] = true
			}
		}
		for _, s := range o.steps { // nested: one under a closed subnet closes
			if up := o.tree[s].up; up >= 0 && !open[up] {
				open[s] = false
			}
		}
	} else {
		count := len(o.roots)
		for _, s := range o.steps {
			k := len(o.tree[s].kids)
			if count-1+k > room {
				break
			}
			open[s] = true
			count += k - 1
		}
	}
	if g.manual {
		g.viewTree()
	}
	mine := make([]bool, n)
	for _, t := range user {
		if g.manual && !g.tvReach[t] {
			continue // opened by hand, it stays open while in view (D143)
		}
		for a := t; a >= 0 && !mine[a]; a = o.tree[a].up {
			mine[a], open[a] = true, true
		}
	}

	// What is drawn: each closed root, and for each open subnet its closed parts on screen (vis)
	// and, if any are off screen (hid), one node for them (D145). At the fitted view none is.
	off := func(k int32) bool { return g.manual && !g.tvOn[k] }
	vis, hid := make([]int32, n), make([]int32, n)
	cost := func(t int32) int {
		if hid[t] > 0 {
			return int(vis[t]) + 1
		}
		return int(vis[t])
	}
	count := func(s int32) {
		vis[s], hid[s] = 0, 0
		for _, k := range o.tree[s].kids {
			switch {
			case open[k]:
			case off(k):
				hid[s]++
			default:
				vis[s]++
			}
		}
	}
	total := 0
	for _, r := range o.roots {
		if !open[r] {
			total++
		}
	}
	for t := range int32(n) {
		if open[t] {
			count(t)
			total += cost(t)
		}
	}
	// set opens or closes s, one whose parts are closed, keeping total.
	set := func(s int32, on bool) {
		up := o.tree[s].up
		if up >= 0 {
			total -= cost(up)
		}
		d := int32(1)
		if on {
			open[s] = true
			count(s)
			total += cost(s)
			d = -1
		} else {
			total -= cost(s)
			open[s] = false
		}
		switch {
		case up < 0:
			total += int(d)
		case off(s):
			hid[up] += d
		default:
			vis[up] += d
		}
		if up >= 0 {
			total += cost(up)
		}
	}
	if g.manual {
		g.inView(open, mine, room, set, func() int { return total })
	}
	for i := len(o.steps) - 1; i >= 0 && total > drawnMost; i-- { // the quietest first
		if s := o.steps[i]; open[s] && !mine[s] && !g.openKid(open, s) {
			set(s, false)
		}
	}
	part = map[int32]int{}
	for i := len(user) - 1; i >= 0 && total > drawnMost; i-- {
		u := user[i]
		opened := int32(0)
		for _, c := range o.tree[u].kids {
			if open[c] {
				opened++
			}
		}
		// Shown: its open parts, then its busiest closed ones up to show, then one for the rest.
		show := max(int(opened+vis[u])+cost(u)-int(vis[u])-1-(total-drawnMost), int(opened), 1)
		if show >= int(opened+vis[u]) {
			continue
		}
		part[u] = show
		total -= cost(u) - (show - int(opened) + 1)
	}
	hide = make([]bool, n)
	for t := range int32(n) {
		if up := o.tree[t].up; up >= 0 && open[up] && !open[t] && off(t) {
			hide[t] = true
		}
	}
	return open, hide, part
}

// openKid reports whether a subnet s unfolds into is open.
func (g *Graph) openKid(open []bool, s int32) bool {
	for _, k := range g.order.tree[s].kids {
		if open[k] {
			return true
		}
	}
	return false
}

// inView changes open for what is on screen (D143), opening and closing with set, which keeps
// total, the nodes drawn. Subnets with nothing on screen fold; if more nodes are on screen than
// room, the quietest on screen fold (a zoom out); then the busiest subnets with something on
// screen open, in the unfold order, while the nodes on screen fit room and at most drawnMost are
// drawn. So zooming in never folds a node in view. The user's (mine) stay open.
func (g *Graph) inView(open, mine []bool, room int, set func(int32, bool), total func() int) {
	o := g.order
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	kidsOn := func(s int32) (n int) {
		for _, k := range o.tree[s].kids {
			n += b2i(g.tvOn[k])
		}
		return n
	}
	// drawn: a closed node under open ones, or an open subnet with every part off screen, which
	// is drawn itself (folded).
	drawn := func(t int32) bool {
		if up := o.tree[t].up; up >= 0 && !open[up] {
			return false
		}
		return !open[t] || !g.openKid(open, t) && kidsOn(t) == 0
	}
	on := func(t int32) int { return b2i(drawn(t) && g.tvOn[t]) }
	// near is the nodes on screen that toggling s can change: s, its parts and the subnet above.
	near := func(s int32) (n int) {
		n = on(s)
		for _, k := range o.tree[s].kids {
			n += on(k)
		}
		if up := o.tree[s].up; up >= 0 {
			n += on(up)
		}
		return n
	}
	for i := len(o.steps) - 1; i >= 0; i-- {
		if s := o.steps[i]; open[s] && !mine[s] && !g.tvReach[s] && !g.openKid(open, s) {
			set(s, false)
		}
	}
	shown := 0 // nodes on screen; a subnet's rest is drawn off screen
	for t := range int32(len(o.tree)) {
		shown += on(t)
	}
	for i := len(o.steps) - 1; i >= 0 && shown > room; i-- {
		if s := o.steps[i]; open[s] && !mine[s] && !g.openKid(open, s) {
			was := near(s)
			set(s, false)
			shown += near(s) - was
		}
	}
	for _, s := range o.steps {
		if open[s] || !drawn(s) || !g.tvOn[s] {
			continue
		}
		was := near(s)
		set(s, true)
		d := near(s) - was
		if shown+d > room || total() > drawnMost {
			set(s, false)
			continue
		}
		shown += d
	}
}

// viewTree works out, for every node of the tree, whether it would be drawn on screen (tvOn) and
// whether it or any node inside it would (tvReach): a node holding laid-out nodes is drawn at
// their centre, a laid-out node where it is, one inside a laid-out node on its spiral (D142).
func (g *Graph) viewTree() {
	d, o := g.graphData, g.order
	n := len(o.tree)
	g.tvSum, g.tvN = grow(g.tvSum[:0], n)[:n], grow(g.tvN[:0], n)[:n]
	g.tvOn, g.tvReach = grow(g.tvOn[:0], n)[:n], grow(g.tvReach[:0], n)[:n]
	clear(g.tvSum)
	clear(g.tvN)
	clear(g.tvReach)
	w, h := float32(g.size.X), float32(g.size.Y)
	near := func(p f32.Point) bool { return p.X >= 0 && p.Y >= 0 && p.X <= w && p.Y <= h }
	for fi, id := range g.fineRep {
		if !g.isShown(id) {
			continue
		}
		p := g.shown[id]
		for t := d.treeAt[d.fine.nodes[fi].prefix]; t >= 0; t = o.tree[t].up {
			g.tvSum[t] = g.tvSum[t].Add(p)
			g.tvN[t]++
		}
	}
	g.tpFrame++
	for t := range int32(n) {
		g.tvOn[t] = false
		if g.tvN[t] > 0 {
			g.tvOn[t] = near(g.toScreen(g.tvSum[t].Mul(1 / float32(g.tvN[t]))))
		} else if !d.coarse[t] {
			if p, ok := g.treePos(t); ok {
				g.tvOn[t] = near(g.toScreen(p))
			}
		}
		if g.tvOn[t] && (!d.coarse[t] || d.fineAt[t] >= 0) { // a place of its own, not a centre
			for a := t; a >= 0 && !g.tvReach[a]; a = o.tree[a].up {
				g.tvReach[a] = true
			}
		}
	}
}

// folded draws d folded as open: an open subnet's parts that hide marks, and past part's count
// its quietest closed ones, are drawn as one node for its rest, where its busiest of them is
// (D145, D113(3)); a rest of one part is drawn as that part, and a rest of all its parts as the
// subnet itself.
func (d *graphData) folded(open, hide []bool, part map[int32]int, key cutKey) *graphCut {
	o := d.order
	type item struct {
		n                    foldNode
		tree, restOf, restAt int32
		cramped              bool
	}
	var items []item
	var walk func(i int32)
	walk = func(i int32) {
		t := &o.tree[i]
		if !open[i] {
			items = append(items, item{t.foldNode, i, -1, -1, false})
			return
		}
		var shown, rest []int32
		for _, k := range t.kids {
			if hide[k] {
				rest = append(rest, k)
			} else {
				shown = append(shown, k)
			}
		}
		show, cramped := part[i]
		if cramped {
			first := func(k int32) int32 {
				if open[k] {
					return d.rankOf[k] - math.MaxInt32
				}
				return d.rankOf[k]
			}
			slices.SortFunc(shown, func(a, b int32) int { return cmp.Compare(first(a), first(b)) })
			shown, rest = shown[:show], append(rest, shown[show:]...)
		}
		if len(shown) == 0 && !cramped { // every part off screen: the subnet itself, in its place
			items = append(items, item{t.foldNode, i, -1, -1, false})
			return
		}
		if len(rest) == 1 {
			shown, rest = append(shown, rest...), nil
		}
		for _, k := range shown {
			walk(k)
		}
		if len(rest) == 0 {
			return
		}
		n := foldNode{prefix: t.prefix, parent: t.prefix}
		at := rest[0]
		for _, k := range rest {
			n.members = append(n.members, o.tree[k].members...)
			n.packets += o.tree[k].packets
			if d.rankOf[k] < d.rankOf[at] {
				at = k
			}
		}
		slices.Sort(n.members)
		items = append(items, item{n, -1, i, at, cramped})
	}
	for _, r := range o.roots {
		walk(r)
	}
	slices.SortStableFunc(items, func(a, b item) int {
		return cmp.Or(cmp.Compare(b.n.packets, a.n.packets), comparePrefix(a.n.prefix, b.n.prefix))
	})
	c := &graphCut{data: d, key: key}
	for _, it := range items {
		c.nodes = append(c.nodes, it.n)
		c.tree, c.restOf, c.restAt = append(c.tree, it.tree), append(c.restOf, it.restOf), append(c.restAt, it.restAt)
		c.cramped = append(c.cramped, it.cramped)
	}
	return c
}

// draw works out c's edges, inside traffic, sizes, names and subnets from the conversations.
func (c *graphCut) draw() {
	d := c.data
	c.of = make([]int32, len(d.eps))
	for i := range c.of {
		c.of[i] = -1
	}
	for i, n := range c.nodes {
		for _, id := range n.members {
			c.of[id] = int32(i)
		}
	}
	c.fineTo = make([]int32, len(d.fine.nodes))
	for i, fn := range d.fine.nodes {
		c.fineTo[i] = -1
		if n := c.of[fn.members[0]]; n >= 0 && len(c.nodes[n].members) >= len(fn.members) {
			c.fineTo[i] = n
		}
	}
	c.restFine = make([]int32, len(d.fine.nodes)) // a rest sits where its busiest part is (D145)
	for i := range c.restFine {
		c.restFine[i] = -1
	}
	for r, at := range c.restAt {
		if at >= 0 && d.coarse[at] {
			for _, m := range d.order.tree[at].members {
				if fi := d.fine.of[m]; fi >= 0 {
					c.restFine[fi] = int32(r)
				}
			}
		}
	}
	c.inside = make([][2]int64, len(c.nodes))
	c.convEdge = make([]int32, len(d.convs))
	pair := map[[2]int32]int32{}
	for i, cv := range d.convs {
		c.convEdge[i] = -1
		if d.convPacks[i] == 0 || cv.A == cv.B {
			continue
		}
		a, b := c.of[cv.A], c.of[cv.B]
		if a < 0 || b < 0 {
			continue
		}
		if a == b {
			c.inside[a][0] += d.convPacks[i]
			c.inside[a][1] += d.convBytes[i]
			continue
		}
		k := [2]int32{min(a, b), max(a, b)}
		e, ok := pair[k]
		if !ok {
			e = int32(len(c.edges))
			pair[k] = e
			c.edges = append(c.edges, graphEdge{a: k[0], b: k[1]})
		}
		c.edges[e].packets += d.convPacks[i]
		c.edges[e].bytes += d.convBytes[i]
		c.edges[e].convs++
		c.convEdge[i] = e
	}
	var peak int64 = 1
	for _, e := range c.edges {
		peak = max(peak, e.bytes)
	}
	for i := range c.edges {
		t := math.Log1p(float64(c.edges[i].bytes)) / math.Log1p(float64(peak))
		c.edges[i].tier = uint8(min(int(t*3), 2))
	}
	c.share = nodeShares(c.nodes)
	groups := map[string]int32{}
	c.group = make([]int32, len(c.nodes))
	for i, n := range c.nodes {
		name := nodeName(n, d.eps)
		if c.restOf[i] >= 0 {
			name = fmt.Sprintf("%s · %d more", n.prefix, len(n.members))
			if c.cramped[i] {
				c.short = append(c.short, fmt.Sprintf("%d endpoints of %s", len(n.members), n.prefix))
			}
		}
		c.name = append(c.name, name)
		c.group[i] = -1
		if len(n.members) > 1 {
			continue
		}
		k := groupName(n, d.eps)
		g, ok := groups[k]
		if !ok {
			g = int32(len(groups))
			groups[k] = g
			c.prefix = append(c.prefix, k)
		}
		c.group[i] = g
	}
}

// nodeOf is the node holding endpoint id, or -1.
func (c *graphCut) nodeOf(id engine.EndpointID) int32 {
	if int(id) >= len(c.of) {
		return -1
	}
	return c.of[id]
}

// recut folds again when the count, the room or the subnets the user opened have changed. A node
// that unfolds starts where it was, so its parts spread from there; one that folds starts at its
// parts' centre (D84.4).
func (g *Graph) recut() {
	key := cutKey{data: g.graphData, room: g.readableAt(1), opened: g.openGen, manual: g.manual}
	if g.manual {
		key.centre, key.scale = g.centre, g.scale
	}
	if g.cut != nil && g.cut.key == key {
		return
	}
	var user []int32
	kept := g.opened[:0]
	for _, p := range g.opened { // a subnet the count no longer has, or no longer folds, is dropped
		if t, ok := g.treeAt[p]; ok && len(g.order.tree[t].kids) > 0 {
			user, kept = append(user, t), append(kept, p)
		}
	}
	g.opened = kept
	if n := len(g.order.tree); len(g.tpAt) != n {
		g.tpAt, g.tpPos, g.tpOK = make([]uint32, n), make([]f32.Point, n), make([]bool, n)
	}
	open, hide, part := g.opens(key.room, user)
	g.opened = slices.DeleteFunc(g.opened, func(p netip.Prefix) bool { return !open[g.treeAt[p]] }) // folded out of view
	g.openSet = map[netip.Prefix]bool{}
	for t, on := range open {
		if on {
			g.openSet[g.order.tree[t].prefix] = true
		}
	}
	c := g.folded(open, hide, part, key)
	old, oldPos, oldSet := g.cut, g.pos, g.posSet
	if old != nil && old.data == c.data && slices.Equal(old.tree, c.tree) && slices.Equal(old.restAt, c.restAt) {
		old.key = key // the same folding
		return
	}
	c.draw()
	g.cut = c
	g.pos, g.posSet = make([]f32.Point, len(c.nodes)), make([]bool, len(c.nodes))
	if old == nil {
		return
	}
	for i, n := range c.nodes {
		o := old.nodeOf(engine.EndpointID(n.members[0]))
		if o >= 0 && oldSet[o] && len(old.nodes[o].members) >= len(n.members) {
			g.pos[i], g.posSet[i] = oldPos[o], true
		}
	}
}

// unfold opens folded node n, whatever its traffic (D142); it reports whether it did.
func (g *Graph) unfold(n int32) bool {
	c := g.cut
	if c == nil || n < 0 || int(n) >= len(c.nodes) || c.tree[n] < 0 || len(c.nodes[n].members) < 2 {
		return false
	}
	g.opened = append(g.opened, c.nodes[n].prefix)
	g.openGen++
	return true
}

// eachSelected calls f on each drawn node whose endpoints are all selected, and reports whether
// any call returned true. The nodes are taken first, so f may change the folding.
func (g *Graph) eachSelected(f func(int32) bool) bool {
	c := g.cut
	if c == nil || g.s == nil || g.s.sel.kind != selEndpoints || g.s.sel.count() == 0 {
		return false
	}
	var nodes []int32
	for i, n := range c.nodes {
		all := true
		for _, id := range n.members {
			all = all && g.s.sel.has(selEndpoints, uint32(id))
		}
		if all {
			nodes = append(nodes, int32(i))
		}
	}
	did := false
	for _, n := range nodes {
		did = f(n) || did
	}
	return did
}

// canUnfold reports whether node n is folded and can be opened.
func (g *Graph) canUnfold(n int32) bool {
	return g.cut.tree[n] >= 0 && len(g.cut.nodes[n].members) > 1
}

// canFold reports whether node n is part of a subnet the user opened.
func (g *Graph) canFold(n int32) bool { return g.openedOver(n) >= 0 }

// openedOver is the subnet the user opened that node n is part of, a node of the tree, or -1.
func (g *Graph) openedOver(n int32) int32 {
	c := g.cut
	t := c.tree[n]
	if t < 0 {
		t = c.restOf[n]
	} else {
		t = g.order.tree[t].up
	}
	for ; t >= 0; t = g.order.tree[t].up {
		if slices.Contains(g.opened, g.order.tree[t].prefix) {
			return t
		}
	}
	return -1
}

// fold closes the subnet the user opened that node n is part of, and any they opened inside it
// (D142); it reports whether there was one.
func (g *Graph) fold(n int32) bool {
	if g.cut == nil || n < 0 || int(n) >= len(g.cut.nodes) {
		return false
	}
	t := g.openedOver(n)
	if t < 0 {
		return false
	}
	p := g.order.tree[t].prefix
	inside := func(q netip.Prefix) bool { return p.Bits() <= q.Bits() && p.Contains(q.Addr()) }
	g.opened = slices.DeleteFunc(g.opened, inside)
	maps.DeleteFunc(g.openSet, func(q netip.Prefix, _ bool) bool { return inside(q) })
	g.openGen++
	return true
}

// place moves each node of the cut towards where it is drawn, by k: the centre of the laid-out
// nodes it holds, or its place on its parent's spiral; it reports whether any still moves.
func (g *Graph) place(k float32) bool {
	c := g.cut
	n := len(c.nodes)
	g.ctrSum, g.ctrN = grow(g.ctrSum[:0], n)[:n], grow(g.ctrN[:0], n)[:n]
	clear(g.ctrSum)
	clear(g.ctrN)
	for i, id := range g.fineRep {
		t := c.fineTo[i]
		if t >= 0 && c.restOf[t] >= 0 {
			t = c.restFine[i] // a rest sits where its busiest part is, not at the centre of all
		}
		if t >= 0 && g.isShown(id) {
			g.ctrSum[t] = g.ctrSum[t].Add(g.shown[id])
			g.ctrN[t]++
		}
	}
	g.tpFrame++
	moving := false
	for i := range n {
		var t f32.Point
		switch ok := false; {
		case g.ctrN[i] > 0:
			t = g.ctrSum[i].Mul(1 / float32(g.ctrN[i]))
		case c.tree[i] >= 0:
			if t, ok = g.treePos(c.tree[i]); !ok {
				continue
			}
		default:
			if t, ok = g.treePos(c.restAt[i]); !ok {
				continue
			}
		}
		if !g.posSet[i] || k >= 1 {
			g.pos[i], g.posSet[i] = t, true
			continue
		}
		d := t.Sub(g.pos[i])
		if d.X*d.X+d.Y*d.Y < 1e-6 {
			g.pos[i] = t
			continue
		}
		g.pos[i] = g.pos[i].Add(d.Mul(k))
		moving = true
	}
	return moving
}

// treePos is where tree node t is drawn when it lies inside a laid-out node: on a spiral around
// the node it unfolded from, its busiest part at the centre, so opening it moves nothing else
// (D142, D84(4)). Positions are kept for the frame.
func (g *Graph) treePos(t int32) (f32.Point, bool) {
	if g.tpAt[t] == g.tpFrame {
		return g.tpPos[t], g.tpOK[t]
	}
	var p f32.Point
	ok := false
	if fi := g.fineAt[t]; fi >= 0 {
		if id := g.fineRep[fi]; g.isShown(id) {
			p, ok = g.shown[id], true
		}
	} else if up := g.order.tree[t].up; up >= 0 {
		if p, ok = g.treePos(up); ok {
			p = p.Add(spiral(g.rankOf[t]))
		}
	}
	g.tpAt[t], g.tpPos[t], g.tpOK[t] = g.tpFrame, p, ok
	return p, ok
}

// spiral is the k-th place on a sunflower spiral, about look.minSep apart, the 0th at its centre.
func spiral(k int32) f32.Point {
	r := 0.6 * look.minSep * float32(math.Sqrt(float64(k)))
	a := float64(k) * 2.39996323 // the golden angle
	return f32.Pt(r*float32(math.Cos(a)), r*float32(math.Sin(a)))
}

func (g *Graph) snapStill() {
	nodes := g.still.nodesOf()
	s := &layoutSnap{nodes: nodes, pos: make([]f32.Point, len(nodes)), settled: true}
	for i, n := range nodes {
		s.pos[i] = g.still.at(n)
	}
	g.setSnap(s)
}

// setSnap takes a newly published layout.
func (g *Graph) setSnap(s *layoutSnap) {
	if g.snap != nil {
		for _, id := range g.snap.nodes {
			g.inSnap[id] = false
		}
	}
	g.snap = s
	if s == nil {
		return
	}
	for _, id := range s.nodes {
		if int(id) >= len(g.inSnap) {
			g.inSnap, g.target = grow(g.inSnap, int(id)+1), grow(g.target, int(id)+1)
		}
	}
	for i, id := range s.nodes {
		g.inSnap[id], g.target[id] = true, s.pos[i]
	}
}

// setAspect repacks the groups when the pane's shape changes materially (D71).
func (g *Graph) setAspect(size image.Point) {
	if size.X <= 0 || size.Y <= 0 {
		return
	}
	a := float32(size.X) / float32(size.Y)
	if g.sentAspect != 0 && a/g.sentAspect < 1.1 && g.sentAspect/a < 1.1 {
		return
	}
	g.sentAspect = a
	if g.still != nil {
		g.still.aspect = a
		g.still.pack()
		g.snapStill()
	} else {
		g.worker.setAspect(a)
	}
}

// easing returns how far, from 0 to 1, shown positions and the fitted view move towards their
// targets this frame.
func (g *Graph) easing(now time.Time) float32 {
	k := float32(1)
	if g.still == nil && !g.shownAt.IsZero() {
		dt := min(now.Sub(g.shownAt).Seconds(), 0.1)
		k = float32(1 - math.Exp(-dt/easeTime))
	}
	g.shownAt = now
	return k
}

// ease moves shown positions by k towards the published ones; it reports whether any still
// moves.
func (g *Graph) ease(k float32) bool {
	g.shown, g.placed = grow(g.shown, len(g.target)), grow(g.placed, len(g.target))
	moving := false
	for _, id := range g.fineRep {
		if int(id) >= len(g.inSnap) || !g.inSnap[id] {
			continue
		}
		t := g.target[id]
		if !g.placed[id] {
			g.shown[id], g.placed[id] = t, true
			continue
		}
		d := t.Sub(g.shown[id])
		if d.X*d.X+d.Y*d.Y < 1e-6 {
			g.shown[id] = t
			continue
		}
		g.shown[id] = g.shown[id].Add(d.Mul(k))
		moving = true
	}
	return moving
}

// grow extends s to at least n, keeping what it holds.
func grow[T any](s []T, n int) []T {
	if n > len(s) {
		s = append(s, make([]T, n-len(s))...)
	}
	return s
}

// readableAt is how many nodes the pane has room for, one per cellDp² of it, at zoom z over the
// fitted view (D77), at most drawnMost (D44). Folding fits readableAt(1) on screen: zooming in
// shows less of the graph in the same room, so the nodes in view unfold (D140, D143).
func (g *Graph) readableAt(z float32) int {
	cell := float64(look.cellDp * g.dp)
	n := float64(g.size.X) * float64(g.size.Y) / (cell * cell) * float64(z*z)
	return min(drawnMost, max(int(n), 1))
}

// isShown reports whether a laid-out node (by the ID the layout knows it by) has a position.
func (g *Graph) isShown(id int32) bool {
	return int(id) < len(g.inSnap) && g.inSnap[id] && int(id) < len(g.placed) && g.placed[id]
}

// visible reports whether a node of the cut is on screen this frame.
func (g *Graph) visible(n int32) bool {
	return n >= 0 && int(n) < len(g.visGen) && g.visGen[n] == g.gen
}

// fitView works out the view that shows the nodes drawn at the fitted view, folded for its room
// (D77, D140): that room depends only on the pane's size, so the view doesn't change as the zoom
// folds or unfolds them. The nodes go beside the legend's corner or above it, whichever leaves
// the larger drawing (D214). It eases towards that view, unless the user has panned or zoomed;
// it reports whether it still moves.
func (g *Graph) fitView(gtx layout.Context, th *Theme, k float32) bool {
	if g.fitData != g.graphData {
		g.pkMost = 0
		for _, n := range g.graphData.convPacks {
			g.pkMost += n
		}
	}
	g.legSize = g.legendRoom(gtx, th)
	if room := g.readableAt(1); g.fitData != g.graphData || g.fitRoom != room {
		g.fitData, g.fitRoom = g.graphData, room
		f := g.order.cut(min(room, len(g.fine.nodes)))
		g.fitTo = g.fitTo[:0]
		for _, n := range g.fine.nodes {
			g.fitTo = append(g.fitTo, f.of[n.members[0]])
		}
		g.fitN = len(f.nodes)
	}
	g.ctrSum, g.ctrN = grow(g.ctrSum[:0], g.fitN)[:g.fitN], grow(g.ctrN[:0], g.fitN)[:g.fitN]
	clear(g.ctrSum)
	clear(g.ctrN)
	for i, id := range g.fineRep {
		if g.isShown(id) {
			t := g.fitTo[i]
			g.ctrSum[t] = g.ctrSum[t].Add(g.shown[id])
			g.ctrN[t]++
		}
	}
	minP := f32.Pt(math.MaxFloat32, math.MaxFloat32)
	maxP := f32.Pt(-math.MaxFloat32, -math.MaxFloat32)
	found := false
	for i, n := range g.ctrN {
		if n == 0 {
			continue
		}
		p := g.ctrSum[i].Mul(1 / float32(n))
		minP = f32.Pt(min(minP.X, p.X), min(minP.Y, p.Y))
		maxP = f32.Pt(max(maxP.X, p.X), max(maxP.Y, p.Y))
		found = true
	}
	if !found {
		return false
	}
	dp := gtx.Metric.PxPerDp
	margin := 40 * dp
	w, h := max(maxP.X-minP.X, 0.001), max(maxP.Y-minP.Y, 0.001)
	fit := func(r image.Rectangle) float32 {
		sw, sh := max(float32(r.Dx())-2*margin, 1), max(float32(r.Dy())-2*margin, 1)
		return max(min(sw/w, sh/h, maxFitScale*dp), minScale*dp)
	}
	room := image.Rectangle{Max: g.size}
	scale := fit(room)
	if g.legSize != (image.Point{}) {
		leg := g.legendAt(gtx)
		beside, above := room, room
		beside.Min.X, above.Max.Y = leg.Max.X, leg.Min.Y
		room, scale = beside, fit(beside)
		if s := fit(above); s > scale {
			room, scale = above, s
		}
	}
	// The world's centre at the room's centre, not the pane's.
	shift := layout.FPt(room.Min.Add(room.Max)).Mul(0.5).Sub(layout.FPt(g.size).Mul(0.5))
	centre := minP.Add(maxP).Mul(0.5).Sub(shift.Mul(1 / scale))
	g.fitScale = scale
	if g.manual && g.hasView {
		return false
	}
	if !g.hasView || k >= 1 {
		g.centre, g.scale, g.hasView = centre, scale, true
		return false
	}
	g.centre = g.centre.Add(centre.Sub(g.centre).Mul(k))
	g.scale += (scale - g.scale) * k
	d := centre.Sub(g.centre)
	return math.Abs(float64(g.scale/scale-1)) > 0.002 || float64(d.X*d.X+d.Y*d.Y)*float64(g.scale*g.scale) > 0.25
}

func (g *Graph) toScreen(p f32.Point) f32.Point {
	return p.Sub(g.centre).Mul(g.scale).Add(layout.FPt(g.size).Mul(0.5))
}

// zoomAt zooms by f keeping the world point under p (pane pixels) where it is.
func (g *Graph) zoomAt(p f32.Point, f float32) {
	if !g.hasView {
		return
	}
	dp := g.dp
	half := layout.FPt(g.size).Mul(0.5)
	w := g.centre.Add(p.Sub(half).Mul(1 / g.scale))
	g.scale = min(max(g.scale*f, minScale*dp), maxScale*dp)
	g.centre = w.Sub(p.Sub(half).Mul(1 / g.scale))
	g.manual = true
}

// zoom and pan are the keyboard's way to the view (D70); they work on the last frame's size.
func (g *Graph) zoom(dir int) {
	f := float32(zoomStep)
	if dir < 0 {
		f = 1 / f
	}
	g.zoomAt(layout.FPt(g.size).Mul(0.5), f)
}

func (g *Graph) pan(dx, dy float32) {
	if !g.hasView {
		return
	}
	g.centre = g.centre.Add(f32.Pt(dx*float32(g.size.X), dy*float32(g.size.Y)).Mul(1 / g.scale))
	g.manual = true
}

// fit returns to fitting every drawn endpoint in the pane.
func (g *Graph) fit() { g.manual = false }

func (g *Graph) events(gtx layout.Context) {
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  g,
			Kinds:   pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Move | pointer.Leave | pointer.Scroll,
			ScrollY: pointer.ScrollRange{Min: math.MinInt32, Max: math.MaxInt32},
		})
		if !ok {
			return
		}
		e, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		switch e.Kind {
		case pointer.Press:
			if e.Buttons.Contain(pointer.ButtonPrimary) {
				if d := e.Position.Sub(g.pressAt); g.lastPress != 0 && e.Time-g.lastPress < doubleClickIn && d.X*d.X+d.Y*d.Y <= 36*g.dp*g.dp {
					g.unfold(g.nodeAt(e.Position)) // a double-click opens a folded node (D142)
					g.lastPress, g.dragging = 0, false
					continue
				}
				g.lastPress = e.Time
				g.dragging, g.last, g.hovering = true, e.Position, false
				g.pressAt, g.pressMods, g.moved = e.Position, e.Modifiers, false
			}
		case pointer.Drag:
			if d := e.Position.Sub(g.pressAt); d.X*d.X+d.Y*d.Y > 36*g.dp*g.dp {
				g.moved = true // 6 dp: a drag, as for a tab (D40)
			}
			if g.dragging && g.moved && g.hasView { // less is a click, which moves nothing (#90)
				g.centre = g.centre.Sub(e.Position.Sub(g.last).Mul(1 / g.scale))
				g.last, g.manual = e.Position, true
			}
		case pointer.Release, pointer.Cancel:
			if g.dragging && e.Kind == pointer.Release && !g.moved {
				g.click(e.Position, g.pressMods)
			}
			g.dragging = false
			g.hovering, g.hover = e.Kind == pointer.Release, e.Position
		case pointer.Move:
			g.hovering, g.hover = true, e.Position
		case pointer.Leave:
			g.hovering = false
		case pointer.Scroll:
			// A wheel notch is 120; away from the user zooms in.
			g.zoomAt(e.Position, float32(math.Pow(zoomStep, float64(-e.Scroll.Y)/120)))
			g.hovering, g.hover = true, e.Position
		}
	}
}

// Layout draws the pane. win is the window the panes show, which ranks the endpoints (D85);
// travel is how much capture time a pulse takes to cross an edge.
func (g *Graph) Layout(gtx layout.Context, th *Theme, v *engine.View, win engine.Window, playhead, travel time.Duration) layout.Dimensions {
	size := gtx.Constraints.Max
	g.size, g.dp = size, gtx.Metric.PxPerDp
	fillRect(gtx.Ops, image.Rectangle{Max: size}, th.Background)
	area := clip.Rect(image.Rectangle{Max: size}).Push(gtx.Ops)
	event.Op(gtx.Ops, g)
	area.Pop()
	g.events(gtx)

	if g.worker == nil && g.still == nil {
		g.worker = startLayoutWorker(g.wake)
	}
	if g.refresh(v, win, gtx.Now) {
		gtx.Execute(op.InvalidateCmd{At: g.winAt.Add(windowSettle)})
	}
	if g.graphData == nil {
		return layout.Dimensions{Size: size}
	}
	g.setAspect(size)
	if g.worker != nil {
		if s := g.worker.snap.Load(); s != g.snap {
			g.setSnap(s)
		}
	}
	if g.snap == nil {
		return layout.Dimensions{Size: size}
	}
	k := g.easing(gtx.Now)
	moving := g.ease(k)
	if g.fitView(gtx, th, k) {
		moving = true
	}
	g.recut()
	if g.place(k) {
		moving = true
	}
	if moving {
		gtx.Execute(op.InvalidateCmd{})
	}

	c := g.cut
	dp := gtx.Metric.PxPerDp
	nn := len(c.nodes)
	g.scr, g.visGen, g.radius = grow(g.scr, nn), grow(g.visGen, nn), grow(g.radius, nn)
	g.gen++
	// Every node of the cut is shown (D140). A node is sized by its traffic but never wider than
	// a share of the way to the nearest node, so none overlap (D78).
	for i := range nn {
		if g.posSet[i] {
			g.scr[i], g.visGen[i] = g.toScreen(g.pos[i]), g.gen
		}
	}
	// Still: the nodes are where, and as, the last frame drew them. What depends only on them is
	// kept, not worked out or built again (#6).
	g.vis = grow(g.vis[:0], nn)[:nn]
	for i := range int32(nn) {
		g.vis[i] = g.visible(i)
	}
	// Panned: every node moved by the same amount, so the kept layers are drawn under that offset.
	same := c == g.stillCut && dp == g.stillDp && size == g.stillSize && th.Palette == g.stillPal &&
		edgePiece == g.stillPiece && slices.Equal(g.vis, g.stillVis)
	g.unmoved = same && slices.Equal(g.scr[:nn], g.stillScr)
	g.shift, g.kept = f32.Point{}, g.unmoved
	if same && !g.unmoved {
		g.shift, g.kept = g.panOf(nn)
	}
	if !g.kept {
		g.nearest(nn)
		for i := range int32(nn) {
			if g.visible(i) {
				f := c.share[i]
				g.radius[i] = min((look.sizeMinDp+(look.sizeMaxDp-look.sizeMinDp)*f)*dp, look.fill*g.near[i]/2)
			}
		}
		g.stillCut, g.stillDp, g.stillSize, g.stillPal, g.stillPiece = c, dp, size, th.Palette, edgePiece
		g.stillScr, g.stillVis = append(g.stillScr[:0], g.scr[:nn]...), append(g.stillVis[:0], g.vis...)
	}
	g.strengths()

	// Pulses: packets sent in the last `travel`, where they are along their edge. Their
	// conversations' edges are drawn brightest.
	g.active, g.edgePk = grow(g.active, len(c.edges)), grow(g.edgePk, len(c.edges))
	g.busy = g.busy[:0]
	for i := range g.pulses {
		g.pulses[i] = g.pulses[i][:0]
	}
	g.legend = [4]int64{}
	g.flying = g.flying[:0]
	haloR := g.haloRadius(dp)
	pw := engine.Window{Start: playhead - travel, End: playhead + 1} // the pulse window
	if travel > 0 {
		for p, b := range v.ProtocolActivity(pw) {
			g.legend[p] = b.Packets
		}
		width := travel / pulseSlicesPerTravel
		g.ring.cover(v, width, pw.Start, pw.End, v.Progress().Done, func(k int, sl ringSlice) {
			mid := time.Duration(k)*width + width/2 // where the slice's pulses start their crossing
			if mid < pw.Start || mid > playhead {
				return
			}
			f0 := float32(playhead-mid) / float32(travel)
			for _, p := range sl.pulses {
				if int(p.Conv) >= len(c.convEdge) || c.convEdge[p.Conv] < 0 {
					continue // within a folded node: not drawn (D140)
				}
				e := c.convEdge[p.Conv]
				cv := g.convs[p.Conv]
				a, b := c.nodeOf(cv.A), c.nodeOf(cv.B)
				if !g.visible(a) || !g.visible(b) {
					continue
				}
				if g.active[e] != g.gen {
					g.active[e], g.edgePk[e] = g.gen, 0
					g.busy = append(g.busy, e)
				}
				g.edgePk[e] += p.Packets
				f := f0
				if !p.AtoB {
					f = 1 - f
				}
				pa, pb := g.scr[a], g.scr[b]
				at := pa.Add(pb.Sub(pa).Mul(f))
				if at.X >= -haloR && at.Y >= -haloR && at.X <= float32(size.X)+haloR && at.Y <= float32(size.Y)+haloR {
					g.flying = append(g.flying, pulse{at, p.Proto})
				}
			}
		})
	}
	// At most maxPulses of those in the pane, evenly sampled (D44).
	step := (len(g.flying) + maxPulses - 1) / maxPulses
	for i, p := range g.flying {
		if (i+1)%step == 0 {
			g.pulses[p.proto] = append(g.pulses[p.proto], p.at)
		}
	}

	g.shadeSubnets(gtx, th)

	// Edges, dim in three tiers by traffic over the capture, then bright the few with the most
	// packets in the pulse window (D82): the pulses show the rest of the activity.
	for i := range g.segs {
		g.segs[i] = g.segs[i][:0]
	}
	for _, e := range c.edges {
		if g.visible(e.a) && g.visible(e.b) {
			g.segs[e.tier] = append(g.segs[e.tier], g.scr[e.a], g.scr[e.b])
		}
	}
	slices.SortFunc(g.busy, func(a, b int32) int {
		if c := cmp.Compare(g.edgePk[b], g.edgePk[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	g.segActive = g.segActive[:0]
	for _, e := range g.busy[:min(len(g.busy), look.brightMost)] {
		ed := c.edges[e]
		g.segActive = append(g.segActive, g.scr[ed.a], g.scr[ed.b])
	}
	// Every edge is dim, and dimmer as edges cover more of the pane.
	tierAlpha := [3]float32{0.45, 0.8, 1.3}
	tierWidth := [3]float32{0.8, 1.1, 1.6}
	fade := g.edgeFade(tierWidth, dp)
	for i, segs := range g.segs {
		// The colour is set outside the kept layer: a pan changes how much of the edges is in the
		// pane, and so their fade, but not their shapes.
		col := th.Edge
		col.A = uint8(min(float32(col.A)*tierAlpha[i]*fade, 255))
		paint.ColorOp{Color: col}.Add(gtx.Ops)
		g.edgeLayers[i].draw(gtx.Ops, g.kept, g.shift, func(ops *op.Ops) {
			g.pieces[i] = cutPieces(g.pieces[i][:0], segs, edgePiece)
			lineShapes(ops, g.pieces[i], tierWidth[i]*dp)
		})
	}
	lines(gtx.Ops, g.segActive, 1.6*dp, th.EdgeActive)
	g.highlightEdges(gtx, th)

	// Halos fade as they cover more of the pane (D84).
	n := 0
	for _, pts := range g.pulses {
		n += len(pts)
	}
	haloCover := float32(n) * math.Pi * haloR * haloR / max(float32(size.X*size.Y), 1)
	haloA := uint8(max(45*haloR/(2.6*pulseRadius*dp)/(1+look.haloFade*haloCover), 12))
	for proto, pts := range g.pulses {
		shapes(gtx.Ops, pts, shapeCircle, haloR, withAlpha(th.Proto[proto], haloA)) // halo
		shapes(gtx.Ops, pts, pulseShape[proto], pulseRadius*dp, th.Proto[proto])
	}

	// Nodes, sized by their traffic. A ring is a disc under a smaller disc: stroking many
	// circles in one path leaves streaks (lessons: Gio).
	// A subnet's rest (D145) is a muted ring with three dots inside, an ellipsis, not a node.
	g.ctrs, g.rads = g.ctrs[:0], g.rads[:0]
	g.restCtrs, g.restRads = g.restCtrs[:0], g.restRads[:0]
	for i := range int32(nn) {
		switch {
		case !g.visible(i):
		case c.restOf[i] >= 0:
			g.restCtrs, g.restRads = append(g.restCtrs, g.scr[i]), append(g.restRads, g.radius[i])
		default:
			g.ctrs, g.rads = append(g.ctrs, g.scr[i]), append(g.rads, g.radius[i])
		}
	}
	g.ringLayer.draw(gtx.Ops, g.kept, g.shift, func(ops *op.Ops) {
		dots(ops, g.ctrs, g.rads, th.NodeStroke)
		dots(ops, g.restCtrs, g.restRads, th.TextMuted)
	})
	g.highlightNodes(gtx, th)
	g.drawRings(gtx, th)
	g.discLayer.draw(gtx.Ops, g.kept, g.shift, func(ops *op.Ops) {
		for _, rads := range [][]float32{g.rads, g.restRads} {
			for i := range rads {
				rads[i] = max(rads[i]-min(1.5*dp, rads[i]/3), 0)
			}
		}
		dots(ops, g.ctrs, g.rads, th.Node)
		dots(ops, g.restCtrs, g.restRads, th.Background)
		var ell []f32.Point
		var ellR []float32
		for i, p := range g.restCtrs {
			r := g.restRads[i]
			for _, dx := range []float32{-0.45, 0, 0.45} {
				ell, ellR = append(ell, p.Add(f32.Pt(dx*r, 0))), append(ellR, max(0.11*r, 0.8*dp))
			}
		}
		dots(ops, ell, ellR, th.TextMuted)
	})

	tip := g.hovered(gtx, th)
	g.labels = append(g.labels[:0], g.drawLegend(gtx, th))
	if n, ok := g.s.matched(); ok && n == 0 && g.s.filter != nil {
		g.labels = append(g.labels, box(gtx, th, image.Pt(gtx.Dp(8), gtx.Dp(8)), []string{"No packets match " + g.s.filter.String()}, nil))
	} else if len(c.short) > 0 {
		g.labels = append(g.labels, box(gtx, th, image.Pt(gtx.Dp(8), gtx.Dp(8)), []string{"No room: " + strings.Join(c.short, ", ") + " stay folded"}, nil))
	}
	g.drawLabels(gtx, th)
	if tip != nil {
		g.drawTip(gtx, th, tip)
	}
	return layout.Dimensions{Size: size}
}

// pulse is one pulse on its edge.
type pulse struct {
	at    f32.Point
	proto engine.Proto
}

// haloRadius is a pulse halo's radius in pixels: it shrinks with the room between nodes (D84).
func (g *Graph) haloRadius(dp float32) float32 {
	return min(2.6*pulseRadius*dp, max(1.3*pulseRadius*dp, look.haloRoom*look.minSep*g.scale))
}

// edgeFade is the share of its tier's alpha every dim edge keeps: less as the edges, width px·dp
// wide by tier, cover more of the pane (D82). Only what lies inside the pane counts (#91).
func (g *Graph) edgeFade(width [3]float32, dp float32) float32 {
	var ink float32
	for i, segs := range g.segs {
		for j := 0; j+1 < len(segs); j += 2 {
			ink += lengthIn(segs[j], segs[j+1], layout.FPt(g.size)) * width[i] * dp
		}
	}
	cover := ink / max(float32(g.size.X*g.size.Y), 1)
	return look.edgeDim * max(1/(1+look.fade*cover), look.fadeFloor)
}

// lengthIn is how much of the segment from a to b lies inside the rectangle from (0, 0) to size.
func lengthIn(a, b, size f32.Point) float32 {
	d := b.Sub(a)
	t0, t1 := float32(0), float32(1)
	for _, s := range [2][3]float32{{a.X, d.X, size.X}, {a.Y, d.Y, size.Y}} {
		at, by, most := s[0], s[1], s[2]
		if by == 0 {
			if at < 0 || at > most {
				return 0
			}
			continue
		}
		in, out := -at/by, (most-at)/by
		t0, t1 = max(t0, min(in, out)), min(t1, max(in, out))
	}
	return max(t1-t0, 0) * float32(math.Hypot(float64(d.X), float64(d.Y)))
}

// stillLayer is a part of the drawing that depends only on where and how the nodes are drawn,
// kept between frames while they are still, so Gio reuses the path data it built for it instead
// of building it again every frame (#6).
type stillLayer struct {
	ops  op.Ops
	call op.CallOp
	ok   bool
}

// labelSzKey is what a label's size depends on besides its text.
type labelSzKey struct {
	metric unit.Metric
	size   image.Point // the pane's, which bounds a label
	th     *Theme
}

// draw adds the layer to dst: what rec drew last time, moved by shift, if kept; else rec again,
// where it draws.
func (s *stillLayer) draw(dst *op.Ops, kept bool, shift f32.Point, rec func(*op.Ops)) {
	if !kept || !s.ok {
		s.ops.Reset()
		m := op.Record(&s.ops)
		rec(&s.ops)
		s.call, s.ok = m.Stop(), true
		shift = f32.Point{}
	}
	t := op.Affine(f32.AffineId().Offset(shift)).Push(dst) // an offset keeps Gio's path cache (#6)
	s.call.Add(dst)
	t.Pop()
}

// panOf reports whether every visible node of the first nn moved by the same amount since the
// layers were recorded, as a pan moves them, and by how much.
func (g *Graph) panOf(nn int) (f32.Point, bool) {
	var d f32.Point
	first := true
	for i := range nn {
		if !g.vis[i] {
			continue
		}
		e := g.scr[i].Sub(g.stillScr[i])
		if first {
			d, first = e, false
			continue
		}
		if abs32(e.X-d.X) > 0.01 || abs32(e.Y-d.Y) > 0.01 {
			return f32.Point{}, false
		}
	}
	return d, !first
}

// cutPieces appends segs (pairs of points) to out, each cut into equal pieces at most most
// long; most <= 0 keeps them whole. The pieces of a segment meet end to end.
func cutPieces(out, segs []f32.Point, most float32) []f32.Point {
	for j := 0; j+1 < len(segs); j += 2 {
		a, b := segs[j], segs[j+1]
		d := b.Sub(a)
		k := 1
		if most > 0 {
			k = max(int(math.Ceil(math.Hypot(float64(d.X), float64(d.Y))/float64(most))), 1)
		}
		prev := a
		for i := 1; i < k; i++ {
			next := a.Add(d.Mul(float32(i) / float32(k)))
			out = append(out, prev, next)
			prev = next
		}
		out = append(out, prev, b)
	}
	return out
}

// nearest finds each drawn node's distance to the nearest other: a grid of cells as wide as the
// largest node, so a node's nearest is in its own cell or the eight around it, or beyond the size
// that matters.
func (g *Graph) nearest(nn int) {
	g.near = grow(g.near[:0], nn)[:nn]
	cell := 2 * look.sizeMaxDp * g.dp / look.fill
	type key struct{ x, y int32 }
	grid := make(map[key][]int32, nn)
	at := func(p f32.Point) key {
		return key{int32(math.Floor(float64(p.X / cell))), int32(math.Floor(float64(p.Y / cell)))}
	}
	for i := range int32(nn) {
		if g.visible(i) {
			k := at(g.scr[i])
			grid[k] = append(grid[k], i)
		}
	}
	for i := range int32(nn) {
		if !g.visible(i) {
			continue
		}
		best := cell
		k := at(g.scr[i])
		for dx := int32(-1); dx <= 1; dx++ {
			for dy := int32(-1); dy <= 1; dy++ {
				for _, j := range grid[key{k.x + dx, k.y + dy}] {
					if j != i {
						d := g.scr[i].Sub(g.scr[j])
						best = min(best, float32(math.Hypot(float64(d.X), float64(d.Y))))
					}
				}
			}
		}
		g.near[i] = best
	}
}

// strengths works out each node's and edge's selection strength: the strongest of its
// endpoints' or conversations' (D89(3), D140).
func (g *Graph) strengths() {
	c := g.cut
	g.nodeStr = grow(g.nodeStr[:0], len(c.nodes))[:len(c.nodes)]
	g.edgeStr = grow(g.edgeStr[:0], len(c.edges))[:len(c.edges)]
	clear(g.nodeStr)
	clear(g.edgeStr)
	if g.s == nil || g.s.sel.count() == 0 {
		return
	}
	for i, n := range c.nodes {
		for _, id := range n.members {
			g.nodeStr[i] = max(g.nodeStr[i], g.s.strength(selEndpoints, uint32(id)))
		}
	}
	for ci, e := range c.convEdge {
		if e >= 0 {
			g.edgeStr[e] = max(g.edgeStr[e], g.s.strength(selConversations, uint32(ci)))
		}
	}
}

// highlightEdges draws the edges of selected conversations in the warm accent, wider, and those
// carrying selected packets lightly (D89(3)); a summed edge as its strongest conversation.
func (g *Graph) highlightEdges(gtx layout.Context, th *Theme) {
	var sel, lit []f32.Point
	for i, e := range g.cut.edges {
		if !g.visible(e.a) || !g.visible(e.b) {
			continue
		}
		switch g.edgeStr[i] {
		case selected:
			sel = append(sel, g.scr[e.a], g.scr[e.b])
		case carriesSelected:
			lit = append(lit, g.scr[e.a], g.scr[e.b])
		}
	}
	dp := gtx.Metric.PxPerDp
	lines(gtx.Ops, lit, 1.6*dp, withAlpha(th.Playhead, 0x90))
	lines(gtx.Ops, sel, 2.8*dp, th.Playhead)
}

// highlightNodes rings selected endpoints in the warm accent with a thicker ring, and those
// carrying selected packets lightly (D89(3)), over the rings in g.ctrs and g.rads; a folded node
// as its strongest endpoint.
func (g *Graph) highlightNodes(gtx layout.Context, th *Theme) {
	dp := gtx.Metric.PxPerDp
	var selC, litC []f32.Point
	var selR, litR []float32
	for i := range int32(len(g.cut.nodes)) {
		if !g.visible(i) {
			continue
		}
		switch g.nodeStr[i] {
		case selected:
			selC, selR = append(selC, g.scr[i]), append(selR, g.radius[i]+1.5*dp)
		case carriesSelected:
			litC, litR = append(litC, g.scr[i]), append(litR, g.radius[i])
		}
	}
	dots(gtx.Ops, litC, litR, withAlpha(th.Playhead, 0xb0))
	dots(gtx.Ops, selC, selR, th.Playhead)
}

// hovered highlights the node or edge under the pointer and returns its tooltip: a folded node's
// traffic with the rest of the capture and within it (D140), a summed edge's conversations.
func (g *Graph) hovered(gtx layout.Context, th *Theme) []string {
	if !g.hovering || g.dragging {
		return nil
	}
	dp := gtx.Metric.PxPerDp
	c := g.cut
	if best := g.nodeAt(g.hover); best >= 0 {
		ctr, r := g.scr[best], g.radius[best]+2*dp
		dots(gtx.Ops, []f32.Point{ctr}, []float32{r}, th.Playhead)
		dots(gtx.Ops, []f32.Point{ctr}, []float32{r - 2*dp}, th.Node)
		n := c.nodes[best]
		var pk, by int64
		for _, id := range n.members {
			pk, by = pk+g.epPackets[id], by+g.epBytes[id]
		}
		if len(n.members) == 1 {
			return []string{c.name[best], totals(pk, by)}
		}
		in := c.inside[best]     // counted once, though each of its conversations has both ends inside
		if c.restOf[best] >= 0 { // a subnet's rest (D145, D113(3))
			why := "off screen: pan to them"
			if c.cramped[best] {
				why = "with no room to draw"
			}
			return []string{c.name[best], fmt.Sprintf("%d endpoints of %s %s", len(n.members), n.prefix, why),
				totals(pk-2*in[0], by-2*in[1]) + " with the rest", totals(in[0], in[1]) + " within"}
		}
		return []string{c.name[best] + " endpoints", totals(pk-2*in[0], by-2*in[1]) + " with the rest",
			totals(in[0], in[1]) + " within"}
	}
	edge := g.edgeAt(g.hover)
	if edge < 0 {
		return nil
	}
	e := c.edges[edge]
	lines(gtx.Ops, []f32.Point{g.scr[e.a], g.scr[e.b]}, 2.5*dp, th.Playhead)
	rows := []string{c.name[e.a] + " ↔ " + c.name[e.b], totals(e.packets, e.bytes)}
	if e.convs > 1 {
		rows = append(rows, fmt.Sprintf("%d conversations", e.convs))
	}
	return rows
}

// nodeAt is the node drawn at p (within 3 dp of its disc), the nearest if several; −1 if none.
// Positions are the last frame's.
func (g *Graph) nodeAt(p f32.Point) int32 {
	best, bestD := int32(-1), float32(math.MaxFloat32)
	if g.cut == nil {
		return -1
	}
	for i := range int32(len(g.cut.nodes)) {
		if !g.visible(i) {
			continue
		}
		d := g.scr[i].Sub(p)
		dd := d.X*d.X + d.Y*d.Y
		r := g.radius[i] + 3*g.dp
		if dd <= r*r && dd < bestD {
			best, bestD = i, dd
		}
	}
	return best
}

// edgeAt is the index in cut.edges of the edge drawn within 4 dp of p, the nearest; −1 if none.
func (g *Graph) edgeAt(p f32.Point) int {
	edge, edgeD := -1, 4*g.dp
	if g.cut == nil {
		return -1
	}
	for i, e := range g.cut.edges {
		if !g.visible(e.a) || !g.visible(e.b) {
			continue
		}
		if d := segDist(p, g.scr[e.a], g.scr[e.b]); d < edgeD {
			edge, edgeD = i, d
		}
	}
	return edge
}

// subnetLabel is a subnet's name as placed on screen.
type subnetLabel struct {
	r   image.Rectangle
	grp int32
}

// click selects what is under p (P5, D89(1)): see itemAt. Ctrl adds or removes; a click on empty
// space clears.
func (g *Graph) click(p f32.Point, mods key.Modifiers) {
	add := mods.Contain(key.ModShortcut)
	if it, ok := g.itemAt(p); ok {
		g.selectAll(it.kind, it.ids, add)
	} else if !add && g.s != nil {
		g.s.clearSelection()
	}
}

// itemAt is what is under p, as the last frame drew it: a subnet's name its endpoints, drawn or
// not; a node its endpoint, or a folded node its endpoints; an edge its conversation, or a summed
// edge its conversations (D140). Its text is what a menu's Copy gives (D141).
func (g *Graph) itemAt(p f32.Point) (menuItem, bool) {
	if g.s == nil || g.graphData == nil || g.snap == nil || g.cut == nil {
		return menuItem{}, false
	}
	c, pt := g.cut, p.Round()
	for _, l := range g.subLabels {
		if !pt.In(l.r) {
			continue
		}
		pfx, err := netip.ParsePrefix(c.prefix[l.grp])
		if err != nil {
			return menuItem{}, false
		}
		it := menuItem{kind: selEndpoints, text: pfx.String()}
		for _, ep := range g.eps {
			if pfx.Contains(ep.Addr) {
				it.ids = append(it.ids, uint32(ep.ID))
			}
		}
		return it, true
	}
	if n := g.nodeAt(p); n >= 0 {
		it := menuItem{kind: selEndpoints, text: c.nodes[n].prefix.String()}
		for _, id := range c.nodes[n].members {
			it.ids = append(it.ids, uint32(id))
		}
		if len(it.ids) == 1 {
			it.text = itemCopyText(g.s.capture, selEndpoints, it.ids[0])
		}
		return it, true
	}
	if e := g.edgeAt(p); e >= 0 {
		it := menuItem{kind: selConversations, text: c.name[c.edges[e].a] + " ↔ " + c.name[c.edges[e].b]}
		for ci, ce := range c.convEdge {
			if ce == int32(e) {
				it.ids = append(it.ids, uint32(ci))
			}
		}
		if len(it.ids) == 1 {
			it.text = itemCopyText(g.s.capture, selConversations, it.ids[0])
		}
		return it, true
	}
	return menuItem{}, false
}

// selectAll selects ids; with add, they join the selection, or leave it if all were already
// selected.
func (g *Graph) selectAll(k selKind, ids []uint32, add bool) {
	all := true
	for _, id := range ids {
		all = all && g.s.sel.has(k, id)
	}
	switch {
	case !add:
		g.s.selectOnly(k, ids...)
	case all:
		for _, id := range ids {
			g.s.toggleSelected(k, id)
		}
	default:
		g.s.addToSelection(k, ids...)
	}
}

func segDist(p, a, b f32.Point) float32 {
	ab, ap := b.Sub(a), p.Sub(a)
	l2 := ab.X*ab.X + ab.Y*ab.Y
	t := float32(0)
	if l2 > 0 {
		t = min(max((ap.X*ab.X+ap.Y*ab.Y)/l2, 0), 1)
	}
	d := ap.Sub(ab.Mul(t))
	return float32(math.Hypot(float64(d.X), float64(d.Y)))
}

func totals(packets, bytes int64) string {
	unit := "packets"
	if packets == 1 {
		unit = "packet"
	}
	return fmt.Sprintf("%d %s · %s", packets, unit, sizeText(bytes))
}

// sizeText writes a byte count the way people read it: 512 B, 1.4 KB, 23 MB.
func sizeText(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	f, units := float64(n), []string{"KB", "MB", "GB", "TB"}
	for i, u := range units {
		f /= 1000
		if f < 999.5 || i == len(units)-1 {
			if f < 9.95 {
				return fmt.Sprintf("%.1f %s", f, u)
			}
			return fmt.Sprintf("%.0f %s", f, u)
		}
	}
	return ""
}

// drawLabels names the busiest nodes, beside them, only where
// a label collides with nothing else drawn: no node, no other label, not the legend or the note
// (D78). g.labels holds what is already placed; zooming in makes room for more.
func (g *Graph) drawLabels(gtx layout.Context, th *Theme) {
	dp := gtx.Metric.PxPerDp
	pad := int(look.labelPad * dp)
	g.nodeRects = g.nodeRects[:0]
	if k := (labelSzKey{gtx.Metric, g.size, th}); k != g.labelSzFor || len(g.labelSz) > 8*drawnMost {
		g.labelSz, g.labelSzFor = map[string]image.Point{}, k
	}
	if !g.unmoved || len(g.dimInked.on) == 0 { // the dim edges move only with the nodes
		g.dimInked.reset(g.size, int(6*dp))
		if look.edgeFree {
			for _, segs := range g.segs {
				g.dimInked.mark(segs)
			}
		}
	}
	g.inked.reset(g.size, int(6*dp))
	copy(g.inked.on, g.dimInked.on)
	if look.edgeFree {
		g.inked.mark(g.segActive)
	}
	grades := g.ringGrades()
	for i := range int32(len(g.cut.nodes)) {
		if g.visible(i) {
			c, r := g.scr[i], g.ringOut(i, grades, dp)
			g.nodeRects = append(g.nodeRects, image.Rect(int(c.X-r), int(c.Y-r), int(c.X+r)+1, int(c.Y+r)+1))
		}
	}
	bounds := image.Rectangle{Max: g.size}
	free := func(box image.Rectangle) bool {
		r := box.Inset(-pad)
		return box.In(bounds) && !overlaps(g.labels, r) && !overlaps(g.nodeRects, r) && !g.inked.any(r)
	}
	// The selected endpoint's label may cross edges (D240), and is checked against every node's
	// square but its own, whose corners its diagonal places sit in though clear of its disc.
	freeOfEdges := func(box image.Rectangle, own image.Rectangle) bool {
		r := box.Inset(-pad)
		if !box.In(bounds) || overlaps(g.labels, r) {
			return false
		}
		for _, o := range g.nodeRects {
			if o != own && o.Overlaps(r) {
				return false
			}
		}
		return true
	}
	g.drawSubnetLabels(gtx, th, free)
	lg := gtx
	lg.Constraints = layout.Constraints{Max: g.size}
	// The one selected endpoint is labelled first, and may cross edges on a plate; if it still has
	// no room, no other label takes its places, so none reads as its name (D240).
	one := int32(-1)
	for id := range int32(len(g.cut.nodes)) {
		if g.visible(id) && g.nodeStr[id] == selected {
			if one >= 0 || len(g.cut.nodes[id].members) != 1 {
				one = -1
				break
			}
			one = id
		}
	}
	g.labelOrder = append(g.labelOrder[:0], one)
	for id := range int32(len(g.cut.nodes)) { // then busiest first
		if id != one {
			g.labelOrder = append(g.labelOrder, id)
		}
	}
	placed := 0
	for _, id := range g.labelOrder {
		if placed == labelMost {
			break
		}
		if !g.visible(id) {
			continue
		}
		l := material.Label(th.M, unit.Sp(11), g.cut.name[id])
		l.Color = th.TextMuted
		sz, ok := g.labelSz[g.cut.name[id]]
		if !ok { // measured once: shaping every candidate each frame costs more than drawing (#6)
			m := op.Record(gtx.Ops)
			sz = l.Layout(lg).Size
			m.Stop()
			g.labelSz[g.cut.name[id]] = sz
		}
		c, r := g.scr[id], g.ringOut(id, grades, dp)
		gap := r + 3*dp
		w, h, d := float32(sz.X), float32(sz.Y), gap*0.75 // d√2 > gap: the diagonals clear its disc
		places := [8]image.Rectangle{                     // right of the node, else left of it
			{Min: f32.Pt(c.X+gap, c.Y-h/2).Round()},
			{Min: f32.Pt(c.X-gap-w, c.Y-h/2).Round()},
			// The selected endpoint's also above, below, then on the diagonals (D240).
			{Min: f32.Pt(c.X-w/2, c.Y-gap-h).Round()},
			{Min: f32.Pt(c.X-w/2, c.Y+gap).Round()},
			{Min: f32.Pt(c.X+d, c.Y-d-h).Round()},
			{Min: f32.Pt(c.X-d-w, c.Y-d-h).Round()},
			{Min: f32.Pt(c.X+d, c.Y+d).Round()},
			{Min: f32.Pt(c.X-d-w, c.Y+d).Round()},
		}
		tried := places[:2]
		if id == one {
			tried = places[:]
		}
		done := false
		for _, box := range tried {
			box.Max = box.Min.Add(sz)
			if !free(box) && (id != one || !freeOfEdges(box, image.Rect(int(c.X-r), int(c.Y-r), int(c.X+r)+1, int(c.Y+r)+1))) {
				continue
			}
			g.labels = append(g.labels, box)
			if id == one {
				plate := box.Inset(-pad)
				paint.FillShape(gtx.Ops, th.Background, clip.UniformRRect(plate, pad).Op(gtx.Ops))
			}
			off := op.Offset(box.Min).Push(gtx.Ops)
			l.Layout(lg)
			off.Pop()
			logText(g.cut.name[id], g.cut.name[id], box, bounds)
			placed++
			done = true
			break
		}
		if id == one && !done { // its places beside it stay clear, so no other label reads as its name
			for _, box := range places[:2] {
				g.nodeRects = append(g.nodeRects, image.Rectangle{Min: box.Min, Max: box.Min.Add(sz)})
			}
		}
	}
}

// ringOut is how far out from its centre node i is drawn: its disc, the selection's ring around
// it, or its finding's ring (findingmarks.go), which labels keep off (D78, #49).
func (g *Graph) ringOut(i int32, grades []engine.Grade, dp float32) float32 {
	r := g.radius[i]
	if g.nodeStr[i] == selected {
		r = g.radius[i] + 1.5*dp
	}
	if int(i) < len(grades) && grades[i] > 0 {
		r = max(r, g.radius[i]+(3+float32(grades[i]))*dp) // 2.5 dp out, 0.5 + grade wide
	}
	return r
}

// shadeSubnets draws a faint area behind each open subnet's shown endpoints, one group at a time
// so where two meet reads darker, and keeps where to name it (D84); a folded subnet is a node.
func (g *Graph) shadeSubnets(gtx layout.Context, th *Theme) {
	if g.kept && g.shadeLayer.ok { // the areas, and where to name them, as last frame
		g.shadeLayer.draw(gtx.Ops, true, g.shift, nil)
		return
	}
	g.shadeLayer.draw(gtx.Ops, false, f32.Point{}, func(ops *op.Ops) {
		g.shadeAreas(gtx.Metric.PxPerDp, ops, th)
	})
}

func (g *Graph) shadeAreas(dp float32, ops *op.Ops, th *Theme) {
	c := g.cut
	ng := len(c.prefix)
	g.subN, g.subMin, g.subMax = grow(g.subN[:0], ng)[:ng], grow(g.subMin[:0], ng)[:ng], grow(g.subMax[:0], ng)[:ng]
	clear(g.subN)
	for i, grp := range c.group {
		if grp >= 0 && g.visible(int32(i)) {
			g.subN[grp]++
		}
	}
	g.subOrder = g.subOrder[:0]
	for grp := range ng {
		if int(g.subN[grp]) < look.shadeMin {
			continue
		}
		g.subOrder = append(g.subOrder, int32(grp))
		g.ctrs, g.rads = g.ctrs[:0], g.rads[:0]
		lo, hi := f32.Pt(math.MaxFloat32, math.MaxFloat32), f32.Pt(-math.MaxFloat32, -math.MaxFloat32)
		for i, gi := range c.group {
			if gi != int32(grp) || !g.visible(int32(i)) {
				continue
			}
			g.ctrs, g.rads = append(g.ctrs, g.scr[i]), append(g.rads, g.radius[i])
		}
		// Each node's disc reaches most of the way to its nearest neighbour in the subnet, so the
		// discs merge into one area.
		g.reach = grow(g.reach[:0], len(g.ctrs))[:len(g.ctrs)]
		for i, a := range g.ctrs {
			near := float32(math.MaxFloat32)
			for j, b := range g.ctrs {
				if j != i {
					d := a.Sub(b)
					near = min(near, d.X*d.X+d.Y*d.Y)
				}
			}
			g.reach[i] = g.rads[i] + min(max(look.shadeReach*float32(math.Sqrt(float64(near))), 4*dp), look.shadeMaxDp*dp)
		}
		for i, c := range g.ctrs {
			r := g.reach[i]
			lo = f32.Pt(min(lo.X, c.X-r), min(lo.Y, c.Y-r))
			hi = f32.Pt(max(hi.X, c.X+r), max(hi.Y, c.Y+r))
		}
		g.joinSubnet()
		area(ops, g.ctrs, g.reach, g.links, g.linkW, th.Subnet)
		g.subMin[grp], g.subMax[grp] = lo, hi
	}
	slices.SortStableFunc(g.subOrder, func(a, b int32) int { return cmp.Compare(g.subN[b], g.subN[a]) })
}

// joinSubnet links the discs in g.ctrs by a minimum spanning tree (Prim's), so a subnet's area
// is one shape even where its discs don't touch; a link much longer than its discs' reach is left
// out, so a stray endpoint doesn't draw a band across the pane.
func (g *Graph) joinSubnet() {
	n := len(g.ctrs)
	g.links, g.linkW = g.links[:0], g.linkW[:0]
	if n < 2 {
		return
	}
	g.inTree, g.best, g.from = grow(g.inTree[:0], n)[:n], grow(g.best[:0], n)[:n], grow(g.from[:0], n)[:n]
	for i := range n {
		g.inTree[i], g.best[i], g.from[i] = false, math.MaxFloat32, -1
	}
	cur := 0
	for range n - 1 {
		g.inTree[cur] = true
		next := -1
		for j := range n {
			if g.inTree[j] {
				continue
			}
			d := g.ctrs[cur].Sub(g.ctrs[j])
			if dd := d.X*d.X + d.Y*d.Y; dd < g.best[j] {
				g.best[j], g.from[j] = dd, int32(cur)
			}
			if next < 0 || g.best[j] < g.best[next] {
				next = j
			}
		}
		f := g.from[next]
		if l := float32(math.Sqrt(float64(g.best[next]))); l <= 3*(g.reach[next]+g.reach[f]) {
			g.links = append(g.links, [2]int32{f, int32(next)})
			g.linkW = append(g.linkW, 0.6*min(g.reach[next], g.reach[f]))
		}
		cur = next
	}
}

// drawSubnetLabels names the shaded subnets, the largest first, above their area or else below
// it, where the name collides with nothing (D78, D84).
func (g *Graph) drawSubnetLabels(gtx layout.Context, th *Theme, free func(image.Rectangle) bool) {
	lg := gtx
	lg.Constraints = layout.Constraints{Max: g.size}
	g.subLabels = g.subLabels[:0]
	for _, grp := range g.subOrder {
		l := material.Label(th.M, unit.Sp(11), g.cut.prefix[grp])
		l.Color = th.TextMuted
		l.Font.Weight = font.Bold
		m := op.Record(gtx.Ops)
		sz := l.Layout(lg).Size
		text := m.Stop()
		lo, hi := g.subMin[grp].Add(g.shift), g.subMax[grp].Add(g.shift) // where they were recorded, panned
		x := (lo.X+hi.X)/2 - float32(sz.X)/2
		for _, y := range []float32{lo.Y - float32(sz.Y), hi.Y} {
			at := f32.Pt(x, y).Round()
			box := image.Rectangle{Min: at, Max: at.Add(sz)}
			if !free(box) {
				continue
			}
			g.labels = append(g.labels, box)
			g.subLabels = append(g.subLabels, subnetLabel{box, grp})
			logText(g.cut.prefix[grp], g.cut.prefix[grp], box, image.Rectangle{Max: g.size})
			off := op.Offset(at).Push(gtx.Ops)
			text.Add(gtx.Ops)
			off.Pop()
			break
		}
	}
}

// edgeGrid marks the cells of the pane that edges cross.
type edgeGrid struct {
	cell       int
	cols, rows int
	on         []bool
}

func (e *edgeGrid) reset(size image.Point, cell int) {
	e.cell = max(cell, 1)
	e.cols, e.rows = size.X/e.cell+1, size.Y/e.cell+1
	e.on = grow(e.on[:0], e.cols*e.rows)[:e.cols*e.rows]
	clear(e.on)
}

// mark marks every cell the segments (pairs of points) pass through, in half-cell steps.
func (e *edgeGrid) mark(segs []f32.Point) {
	c := float32(e.cell)
	for i := 0; i+1 < len(segs); i += 2 {
		a, b := segs[i], segs[i+1]
		d := b.Sub(a)
		n := int(math.Hypot(float64(d.X), float64(d.Y))/float64(c/2)) + 1
		for k := 0; k <= n; k++ {
			p := a.Add(d.Mul(float32(k) / float32(n)))
			x, y := int(p.X/c), int(p.Y/c)
			if x >= 0 && y >= 0 && x < e.cols && y < e.rows {
				e.on[y*e.cols+x] = true
			}
		}
	}
}

// any reports whether r touches a marked cell.
func (e *edgeGrid) any(r image.Rectangle) bool {
	for y := max(r.Min.Y/e.cell, 0); y <= min((r.Max.Y-1)/e.cell, e.rows-1); y++ {
		for x := max(r.Min.X/e.cell, 0); x <= min((r.Max.X-1)/e.cell, e.cols-1); x++ {
			if e.on[y*e.cols+x] {
				return true
			}
		}
	}
	return false
}

func overlaps(rs []image.Rectangle, r image.Rectangle) bool {
	for _, o := range rs {
		if o.Overlaps(r) {
			return true
		}
	}
	return false
}

// legendRows are the legend's rows with counts.
func legendRows(counts [4]int64) []string {
	var rows []string
	for _, p := range legendOrder {
		rows = append(rows, fmt.Sprintf("%s  %d", protoName[p], counts[p]))
	}
	return append(rows, "Subnet") // the shaded area (D84)
}

// legendRoom is the size kept for the legend: as wide as its counts can grow in this view, so
// the fitted view doesn't shift as they change; zero where it would take more than half the pane
// and is left out (#39).
func (g *Graph) legendRoom(gtx layout.Context, th *Theme) image.Point {
	var most [4]int64
	for p := range most {
		most[p] = max(g.pkMost, g.legend[p])
	}
	sz := boxSize(gtx, th, legendRows(most), true)
	if sz.X > g.size.X/2 || sz.Y > g.size.Y/2 {
		return image.Point{}
	}
	return sz
}

// legendAt is the room kept for the legend in the lower left corner.
func (g *Graph) legendAt(gtx layout.Context) image.Rectangle {
	at := image.Pt(gtx.Dp(8), g.size.Y-g.legSize.Y-gtx.Dp(8))
	return image.Rectangle{Min: at, Max: at.Add(g.legSize)}
}

// drawLegend is the protocol legend in the lower left corner (D72): shape, colour, name and
// packets in the current window. It isn't clickable in M1. It returns the room kept for it, which
// the fitted view keeps clear (D214).
func (g *Graph) drawLegend(gtx layout.Context, th *Theme) image.Rectangle {
	if g.legSize == (image.Point{}) {
		return image.Rectangle{}
	}
	rowH := gtx.Dp(18)
	room := g.legendAt(gtx)
	rows := legendRows(g.legend)
	sz := boxSize(gtx, th, rows, true)
	return box(gtx, th, image.Pt(room.Min.X, room.Max.Y-sz.Y), rows, func(i int, at image.Point) {
		c := layout.FPt(at).Add(f32.Pt(0, float32(rowH)/2))
		r := pulseRadius * gtx.Metric.PxPerDp
		if i == len(legendOrder) {
			sub := th.Subnet
			sub.A = uint8(min(int(sub.A)*3, 255)) // a swatch is small: stronger than the area
			dots(gtx.Ops, []f32.Point{c}, []float32{1.6 * r}, sub)
			return
		}
		p := legendOrder[i]
		shapes(gtx.Ops, []f32.Point{c}, pulseShape[p], r, th.Proto[p])
	})
}

// drawTip shows the hover details beside the pointer, kept inside the pane.
func (g *Graph) drawTip(gtx layout.Context, th *Theme, rows []string) {
	at := g.hover.Round().Add(image.Pt(gtx.Dp(14), gtx.Dp(14)))
	w := 0
	for _, r := range rows {
		w = max(w, len([]rune(r)))
	}
	estW, estH := gtx.Dp(unit.Dp(7*w+20)), len(rows)*gtx.Dp(18)+gtx.Dp(12)
	at.X = max(min(at.X, g.size.X-estW-gtx.Dp(4)), gtx.Dp(4))
	if at.Y+estH > g.size.Y {
		at.Y = max(g.hover.Round().Y-estH-gtx.Dp(8), gtx.Dp(4))
	}
	box(gtx, th, at, rows, nil)
}

// boxSize is how big box draws rows, with a gutter if marked.
func boxSize(gtx layout.Context, th *Theme, rows []string, marked bool) image.Point {
	var mark func(int, image.Point)
	if marked {
		mark = func(int, image.Point) {}
	}
	log := textLog
	textLog = nil // measured, not shown
	m := op.Record(gtx.Ops)
	g := gtx
	g.Constraints.Max.X = 1 << 20
	r := box(g, th, image.Point{}, rows, mark)
	m.Stop()
	textLog = log
	return r.Size()
}

// box draws rows of text on a framed surface at at and returns where; mark, if not nil, draws
// something in a gutter before each row.
func box(gtx layout.Context, th *Theme, at image.Point, rows []string, mark func(i int, at image.Point)) image.Rectangle {
	pad, rowH := gtx.Dp(6), gtx.Dp(18)
	gutter := 0
	if mark != nil {
		gutter = gtx.Dp(18)
	}
	// Rows end inside the pane, shortened with "…" (#39).
	most := min(gtx.Dp(600), gtx.Constraints.Max.X-at.X-2*pad-gutter-gtx.Dp(8))
	if most <= 0 {
		return image.Rectangle{}
	}
	m := op.Record(gtx.Ops)
	w := 0
	lg := gtx
	lg.Constraints = layout.Constraints{Max: image.Pt(most, rowH)}
	ws := make([]int, len(rows))
	for i, r := range rows {
		off := op.Offset(image.Pt(pad+gutter, pad+i*rowH)).Push(gtx.Ops)
		l := material.Label(th.M, unit.Sp(12), r)
		l.Color, l.MaxLines = th.Text, 1
		ws[i] = l.Layout(lg).Size.X
		w = max(w, ws[i])
		off.Pop()
	}
	text := m.Stop()
	r := image.Rectangle{Min: at, Max: at.Add(image.Pt(w+2*pad+gutter, len(rows)*rowH+2*pad))}
	for i, s := range rows {
		x, y := at.X+pad+gutter, at.Y+pad+i*rowH
		logText(s, s, image.Rect(x, y, x+ws[i], y+rowH), r)
	}
	fillRect(gtx.Ops, r, withAlpha(th.Surface, 235))
	frame(gtx.Ops, r, max(gtx.Dp(1), 1), th.Divider)
	off := op.Offset(at).Push(gtx.Ops)
	text.Add(gtx.Ops)
	if mark != nil {
		for i := range rows {
			mark(i, image.Pt(pad+gutter/2, pad+i*rowH))
		}
	}
	off.Pop()
	return r
}
