package ui

import (
	"cmp"
	"container/heap"
	"net/netip"
	"slices"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Subnet folding (#7, D140; spike S24): endpoints fold into subnets on byte boundaries (/8, /16,
// /24; IPv6 /32, /40 … /120, D144) so every endpoint is inside a node the Graph has room for. All start
// folded at the top boundary; the busiest node unfolds into the next boundary's subnets. A node is
// named by the narrowest boundary its endpoints share. The unfold order
// is fixed by the traffic, and room only says how far along it to go, so a folding for more room
// only splits nodes of one for less: zooming in splits, zooming out merges (D84.4).

// foldNode is one node of the Graph: a folded subnet, or one endpoint.
type foldNode struct {
	prefix  netip.Prefix // the subnet, or the endpoint's address as a /32 or /128
	members []int32      // endpoint IDs inside, in ID order
	packets int64        // their packets (the weights passed in)
	parent  netip.Prefix // the node it unfolded from, a boundary or more up; invalid for a top node
}

// folding is the endpoints folded to fit a room.
type folding struct {
	nodes []foldNode // busiest first, ties by prefix
	of    []int32    // endpoint ID → index in nodes; -1 for an endpoint left out
	index map[netip.Prefix]int32
}

// foldOrder is every way the endpoints can fold: their subnets as a tree and the order in which
// its nodes unfold. Built once per count, off the frame; cut is cheap.
type foldOrder struct {
	n     int // endpoints
	tree  []foldTreeNode
	roots []int32 // the top nodes, folded at the top boundary
	steps []int32 // tree nodes in unfold order: the busiest first
}

type foldTreeNode struct {
	foldNode
	kids []int32 // the nodes it unfolds into; none for an endpoint
	up   int32   // the node it unfolds from; -1 for a root
}

var (
	foldBounds4 = []int{8, 16, 24, 32}
	foldBounds6 = []int{32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128}
)

// foldBounds are the boundaries a family folds on, coarsest first, then the address: byte by
// byte, so no unfold makes more than 256 nodes (D144).
func foldBounds(a netip.Addr) []int {
	if a.Is4() {
		return foldBounds4
	}
	return foldBounds6
}

// foldNarrow is the narrowest byte boundary at or below p that still holds every member, so a
// node is named by the subnet its endpoints share and every unfold splits it in two or more; a
// node of one endpoint is that endpoint.
func foldNarrow(p netip.Prefix, members []int32, addr func(int32) netip.Addr) netip.Prefix {
	a := addr(members[0])
	for _, b := range foldBounds(a) {
		if b <= p.Bits() {
			continue
		}
		q, _ := a.Prefix(b)
		for _, id := range members[1:] {
			if !q.Contains(addr(id)) {
				return p
			}
		}
		p = q
	}
	return p
}

// foldTree builds the unfold order of the endpoints whose packets are 0 or more (packets in the
// window, D85); those below 0 are left out.
func foldTree(eps []engine.Endpoint, packets []int64) *foldOrder {
	o := &foldOrder{n: len(eps)}
	addr := func(id int32) netip.Addr { return eps[id].Addr.Unmap() }
	// group adds the nodes members fall into at boundary bits under parent, in prefix order.
	group := func(members []int32, bits func(netip.Addr) int, up int32) []int32 {
		var parent netip.Prefix
		if up >= 0 {
			parent = o.tree[up].prefix
		}
		byP := map[netip.Prefix][]int32{}
		for _, id := range members {
			a := addr(id)
			p, _ := a.Prefix(bits(a))
			byP[p] = append(byP[p], id)
		}
		keys := slices.SortedFunc(func(yield func(netip.Prefix) bool) {
			for p := range byP {
				if !yield(p) {
					return
				}
			}
		}, comparePrefix)
		out := make([]int32, 0, len(keys))
		for _, p := range keys {
			m := byP[p]
			p = foldNarrow(p, m, addr)
			var pk int64
			for _, id := range m {
				pk += packets[id]
			}
			out = append(out, int32(len(o.tree)))
			o.tree = append(o.tree, foldTreeNode{foldNode: foldNode{prefix: p, members: m, packets: pk, parent: parent}, up: up})
		}
		return out
	}
	var in []int32
	for id := range eps {
		if packets[id] >= 0 {
			in = append(in, int32(id))
		}
	}
	o.roots = group(in, func(a netip.Addr) int { return foldBounds(a)[0] }, -1)
	q := &foldQueue{o: o}
	push := func(i int32) {
		if t := &o.tree[i]; t.prefix.Bits() < t.prefix.Addr().BitLen() {
			heap.Push(q, i)
		}
	}
	for _, r := range o.roots {
		push(r)
	}
	for q.Len() > 0 {
		i := heap.Pop(q).(int32)
		p := o.tree[i].prefix
		next := p.Addr().BitLen()
		for _, b := range foldBounds(p.Addr()) {
			if b > p.Bits() {
				next = b
				break
			}
		}
		kids := group(o.tree[i].members, func(netip.Addr) int { return next }, i)
		o.tree[i].kids = kids
		o.steps = append(o.steps, i)
		for _, k := range kids {
			push(k)
		}
	}
	return o
}

// cut is the folding for room: the unfolds in order while the nodes still fit, stopping at the
// first that doesn't. If even the top nodes don't fit, it is the top nodes.
func (o *foldOrder) cut(room int) *folding {
	open := make([]bool, len(o.tree))
	count := len(o.roots)
	for _, s := range o.steps {
		k := len(o.tree[s].kids)
		if count-1+k > room {
			break
		}
		open[s] = true
		count += k - 1
	}
	return o.folding(open)
}

// folding is the folding an open set gives, open indexed by tree node: a node is drawn when it
// isn't open and every node above it is. The Graph keeps its own open set for the view (D143).
func (o *foldOrder) folding(open []bool) *folding {
	f := &folding{of: make([]int32, o.n), index: map[netip.Prefix]int32{}}
	var walk func(i int32)
	walk = func(i int32) {
		if open[i] {
			for _, k := range o.tree[i].kids {
				walk(k)
			}
			return
		}
		f.nodes = append(f.nodes, o.tree[i].foldNode)
	}
	for _, r := range o.roots {
		walk(r)
	}
	slices.SortStableFunc(f.nodes, func(a, b foldNode) int {
		return cmp.Or(cmp.Compare(b.packets, a.packets), comparePrefix(a.prefix, b.prefix))
	})
	for i := range f.of {
		f.of[i] = -1
	}
	for i, n := range f.nodes {
		f.index[n.prefix] = int32(i)
		for _, id := range n.members {
			f.of[id] = int32(i)
		}
	}
	return f
}

// at is the index of the node holding address a, or -1. Given the address of a node of another
// folding of the same endpoints (its prefix's network address) that is as fine or finer, it is
// that node's ancestor or itself: where an unfolded node's members start (D84.4). Going the
// other way, of[] of a node's members gives the nodes it unfolded into.
func (f *folding) at(a netip.Addr) int {
	a = a.Unmap()
	if i, ok := f.index[netip.PrefixFrom(a, a.BitLen())]; ok {
		return int(i)
	}
	b := foldBounds(a)
	for j := len(b) - 2; j >= 0; j-- {
		p, _ := a.Prefix(b[j])
		if i, ok := f.index[p]; ok {
			return int(i)
		}
	}
	return -1
}

func comparePrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// foldQueue orders the nodes still to unfold: the most packets first, ties by prefix.
type foldQueue struct {
	o *foldOrder
	q []int32
}

func (q *foldQueue) Len() int { return len(q.q) }
func (q *foldQueue) Less(i, j int) bool {
	a, b := &q.o.tree[q.q[i]], &q.o.tree[q.q[j]]
	if a.packets != b.packets {
		return a.packets > b.packets
	}
	return comparePrefix(a.prefix, b.prefix) < 0
}
func (q *foldQueue) Swap(i, j int) { q.q[i], q.q[j] = q.q[j], q.q[i] }
func (q *foldQueue) Push(x any)    { q.q = append(q.q, x.(int32)) }
func (q *foldQueue) Pop() any {
	x := q.q[len(q.q)-1]
	q.q = q.q[:len(q.q)-1]
	return x
}
