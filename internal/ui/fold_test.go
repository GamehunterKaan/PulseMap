package ui

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Tests of subnet folding (#7, D140).

// foldEps makes n endpoints: clients packed in a few 10.x /24s, scattered public addresses, IPv6
// in a few /64s, and one IPv4-mapped IPv6 address; packets skewed, some 0, some left out (-1).
func foldEps(n int, seed uint64) ([]engine.Endpoint, []int64) {
	r := rand.New(rand.NewPCG(seed, 7))
	eps := make([]engine.Endpoint, n)
	pk := make([]int64, n)
	for i := range eps {
		var a netip.Addr
		switch k := r.IntN(10); {
		case i == 0:
			a = netip.MustParseAddr("::ffff:10.1.0.1")
		case k < 5:
			a = netip.AddrFrom4([4]byte{10, byte(r.IntN(3)), byte(r.IntN(6)), byte(1 + r.IntN(254))})
		case k < 8:
			a = netip.AddrFrom4([4]byte{byte(1 + r.IntN(222)), byte(r.IntN(256)), byte(r.IntN(256)), byte(1 + r.IntN(254))})
		default:
			b := [16]byte{0xfd, 0, 0, 0, 0, 0, 0, byte(r.IntN(4)), 14: byte(r.IntN(256)), 15: byte(r.IntN(256))}
			a = netip.AddrFrom16(b)
		}
		eps[i] = engine.Endpoint{ID: engine.EndpointID(i), Addr: a}
		pk[i] = int64(r.ExpFloat64() * 1000)
		switch r.IntN(20) {
		case 0:
			pk[i] = 0
		case 1:
			pk[i] = -1
		}
	}
	// Endpoints are unique addresses: drop repeats from the table by leaving them out.
	seen := map[netip.Addr]bool{}
	for i, e := range eps {
		if a := e.Addr.Unmap(); seen[a] {
			pk[i] = -1
		} else {
			seen[a] = true
		}
	}
	return eps, pk
}

// foldOnce is the folding computed directly, as a check on foldTree and cut: from the top nodes,
// the busiest node that can unfold does, while the nodes still fit room.
func foldOnce(eps []engine.Endpoint, pk []int64, room int) []netip.Prefix {
	type node struct {
		p  netip.Prefix
		m  []int
		pk int64
	}
	split := func(m []int, bits int) []node {
		by := map[netip.Prefix]*node{}
		for _, id := range m {
			a := eps[id].Addr.Unmap()
			b := bits
			if b == 0 {
				b = foldBounds(a)[0]
			}
			p, _ := a.Prefix(b)
			if by[p] == nil {
				by[p] = &node{p: p}
			}
			by[p].m = append(by[p].m, id)
			by[p].pk += pk[id]
		}
		var out []node
		for _, n := range by {
			// Narrow to the deepest boundary every member shares.
			for _, b := range foldBounds(n.p.Addr()) {
				if b <= n.p.Bits() {
					continue
				}
				q, _ := eps[n.m[0]].Addr.Unmap().Prefix(b)
				all := true
				for _, id := range n.m {
					all = all && q.Contains(eps[id].Addr.Unmap())
				}
				if !all {
					break
				}
				n.p = q
			}
			out = append(out, *n)
		}
		return out
	}
	var all []int
	for id := range eps {
		if pk[id] >= 0 {
			all = append(all, id)
		}
	}
	nodes := split(all, 0)
	for {
		best := -1
		for i, n := range nodes {
			if n.p.Bits() == n.p.Addr().BitLen() {
				continue
			}
			if best < 0 || n.pk > nodes[best].pk || (n.pk == nodes[best].pk && comparePrefix(n.p, nodes[best].p) < 0) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		n := nodes[best]
		next := 0
		for _, b := range foldBounds(n.p.Addr()) {
			if b > n.p.Bits() {
				next = b
				break
			}
		}
		kids := split(n.m, next)
		if len(nodes)-1+len(kids) > room {
			break
		}
		nodes = append(append(nodes[:best:best], nodes[best+1:]...), kids...)
	}
	out := make([]netip.Prefix, len(nodes))
	for i, n := range nodes {
		out[i] = n.p
	}
	slices.SortFunc(out, comparePrefix)
	return out
}

// Every endpoint with packets 0 or more is in exactly one node, the others in none; a node's
// packets are its members'; nodes come busiest first and fit room once the top level does; a
// node of one endpoint is that endpoint, and a parent holds its node. cut equals the direct
// folding at every room.
func TestFoldCutMatchesDirectFolding(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3} {
		eps, pk := foldEps(600, seed)
		o := foldTree(eps, pk)
		top := len(o.roots)
		for room := 1; room <= 700; room += 1 + room/20 {
			f := o.cut(room)
			got := make([]netip.Prefix, len(f.nodes))
			for i, n := range f.nodes {
				got[i] = n.prefix
			}
			slices.SortFunc(got, comparePrefix)
			if want := foldOnce(eps, pk, room); !slices.Equal(got, want) {
				t.Fatalf("seed %d room %d: cut gives %d nodes, the direct folding %d", seed, room, len(got), len(want))
			}
			if len(f.nodes) > max(room, top) {
				t.Fatalf("room %d: %d nodes (top level %d)", room, len(f.nodes), top)
			}
			for id, i := range f.of {
				if (pk[id] >= 0) != (i >= 0) {
					t.Fatalf("room %d: endpoint %d (packets %d) in node %d", room, id, pk[id], i)
				}
			}
			for i, n := range f.nodes {
				var sum int64
				for _, id := range n.members {
					sum += pk[id]
					if f.of[id] != int32(i) || !n.prefix.Contains(eps[id].Addr.Unmap()) {
						t.Fatalf("room %d: endpoint %d listed in node %v but of says %d", room, id, n.prefix, f.of[id])
					}
				}
				if sum != n.packets || !slices.IsSorted(n.members) {
					t.Fatalf("room %d: node %v packets %d, members' %d", room, n.prefix, n.packets, sum)
				}
				if len(n.members) == 1 && n.prefix.Bits() != n.prefix.Addr().BitLen() {
					t.Fatalf("room %d: a node of one endpoint is %v", room, n.prefix)
				}
				if n.parent.IsValid() && (!n.parent.Contains(n.prefix.Addr()) || n.parent.Bits() >= n.prefix.Bits()) {
					t.Fatalf("room %d: node %v has parent %v", room, n.prefix, n.parent)
				}
				if i > 0 && f.nodes[i-1].packets < n.packets {
					t.Fatalf("room %d: nodes not busiest first", room)
				}
			}
		}
	}
}

// More room only splits nodes (D84.4): each node of a folding for more room is inside one of the
// folding for less, found by at; and at finds every node of a folding in itself.
func TestFoldIsNestedInRoom(t *testing.T) {
	eps, pk := foldEps(800, 9)
	o := foldTree(eps, pk)
	prev := o.cut(1)
	for room := 2; room <= 900; room += 7 {
		f := o.cut(room)
		if len(f.nodes) < len(prev.nodes) {
			t.Fatalf("room %d: %d nodes, fewer than %d at less room", room, len(f.nodes), len(prev.nodes))
		}
		for i, n := range f.nodes {
			j := prev.at(n.prefix.Addr())
			if j < 0 || !prev.nodes[j].prefix.Contains(n.prefix.Addr()) || prev.nodes[j].prefix.Bits() > n.prefix.Bits() {
				t.Fatalf("room %d: node %v isn't inside a node of the folding for less room (at gives %d)", room, n.prefix, j)
			}
			for _, id := range n.members {
				if prev.of[id] != int32(j) {
					t.Fatalf("room %d: node %v's endpoint %d was in node %d, at says %d", room, n.prefix, id, prev.of[id], j)
				}
			}
			if f.at(n.prefix.Addr()) != i {
				t.Fatalf("room %d: at doesn't find node %v in its own folding", room, n.prefix)
			}
		}
		prev = f
	}
}

// The busiest subnet unfolds first, down to its addresses, while the quiet one stays folded;
// IPv6 folds on its own boundaries; a lone address is drawn as itself.
func TestFoldBusiestFirst(t *testing.T) {
	addrs := []string{"10.1.1.1", "10.1.1.2", "10.1.1.3", "10.2.2.1", "10.2.2.2", "10.2.2.3", "198.51.100.7", "fd00::1", "fd00::2"}
	pk := []int64{900, 800, 700, 1, 1, 1, 50, 5, 5}
	eps := make([]engine.Endpoint, len(addrs))
	for i, a := range addrs {
		eps[i] = engine.Endpoint{ID: engine.EndpointID(i), Addr: netip.MustParseAddr(a)}
	}
	o := foldTree(eps, pk)
	names := func(f *folding) (out []string) {
		for _, n := range f.nodes {
			out = append(out, n.prefix.String())
		}
		return out
	}
	for _, tc := range []struct {
		room int
		want []string
	}{
		{1, []string{"10.0.0.0/8", "198.51.100.7/32", "fd00::/120"}},
		{3, []string{"10.0.0.0/8", "198.51.100.7/32", "fd00::/120"}},
		{4, []string{"10.1.1.0/24", "198.51.100.7/32", "fd00::/120", "10.2.2.0/24"}},
		{6, []string{"10.1.1.1/32", "10.1.1.2/32", "10.1.1.3/32", "198.51.100.7/32", "fd00::/120", "10.2.2.0/24"}},
		{8, []string{"10.1.1.1/32", "10.1.1.2/32", "10.1.1.3/32", "198.51.100.7/32", "fd00::1/128", "fd00::2/128", "10.2.2.0/24"}},
		{9, []string{"10.1.1.1/32", "10.1.1.2/32", "10.1.1.3/32", "198.51.100.7/32", "fd00::1/128", "fd00::2/128", "10.2.2.1/32", "10.2.2.2/32", "10.2.2.3/32"}},
	} {
		if got := names(o.cut(tc.room)); !slices.Equal(got, tc.want) {
			t.Errorf("room %d: %v, want %v", tc.room, got, tc.want)
		}
	}
	f := o.cut(6)
	if n := f.nodes[0]; n.parent.String() != "10.1.1.0/24" {
		t.Errorf("10.1.1.1's parent is %v", n.parent)
	}
	if n := o.cut(4).nodes[0]; n.parent.String() != "10.0.0.0/8" {
		t.Errorf("10.1.1.0/24's parent is %v, want the /8 it unfolded from", n.parent)
	}
	if n := f.nodes[3]; n.parent.IsValid() {
		t.Errorf("a top node has parent %v", n.parent)
	}
}

// Left out: endpoints with packets below 0; kept: those with 0 (C's call: inclusion doesn't
// depend on the window's weight).
func TestFoldInclusion(t *testing.T) {
	eps := []engine.Endpoint{{ID: 0, Addr: netip.MustParseAddr("10.0.0.1")}, {ID: 1, Addr: netip.MustParseAddr("10.0.0.2")}, {ID: 2, Addr: netip.MustParseAddr("10.0.0.3")}}
	f := foldTree(eps, []int64{5, 0, -1}).cut(10)
	if len(f.nodes) != 2 || !slices.Equal(f.of, []int32{0, 1, -1}) {
		t.Fatalf("nodes %v, of %v", f.nodes, f.of)
	}
	if f := foldTree(nil, nil).cut(10); len(f.nodes) != 0 {
		t.Fatalf("no endpoints: %v", f.nodes)
	}
}

// IPv6 folds byte by byte (D144): a /64 of more than 500 addresses, random or sequential, and a
// /48 of more than 500 active /64s open at room 500, and no unfold makes more than 256 nodes.
func TestFoldIPv6ByteByByte(t *testing.T) {
	r := rand.New(rand.NewPCG(144, 1))
	addr := func(set func(b *[16]byte)) netip.Addr {
		b := [16]byte{0x20, 0x01, 0x0d, 0xb8, 7: 1}
		set(&b)
		return netip.AddrFrom16(b)
	}
	for _, tc := range []struct {
		name string
		at   func(i int) netip.Addr
		top  string
	}{
		{"a /64 of random interface IDs", func(int) netip.Addr {
			return addr(func(b *[16]byte) {
				for j := 8; j < 16; j++ {
					b[j] = byte(r.IntN(256))
				}
			})
		}, "2001:db8:0:1::/64"},
		{"a /64 of ::1 to ::600", func(i int) netip.Addr {
			return addr(func(b *[16]byte) { b[14], b[15] = byte((i+1)>>8), byte(i+1) })
		}, "2001:db8:0:1::/112"},
		{"a /48 of 600 active /64s", func(i int) netip.Addr {
			return addr(func(b *[16]byte) { b[6], b[7], b[15] = byte(i>>8), byte(i), 1 })
		}, "2001:db8::/48"},
	} {
		var eps []engine.Endpoint
		var pk []int64
		for i := range 600 {
			eps = append(eps, engine.Endpoint{ID: engine.EndpointID(i), Addr: tc.at(i)})
			pk = append(pk, int64(1+r.IntN(1000)))
		}
		o := foldTree(eps, pk)
		for _, s := range o.steps {
			if k := len(o.tree[s].kids); k > 256 {
				t.Errorf("%s: %v unfolds into %d nodes", tc.name, o.tree[s].prefix, k)
			}
		}
		if f := o.cut(1); len(f.nodes) != 1 || f.nodes[0].prefix.String() != tc.top {
			t.Fatalf("%s: room 1 gives %v, want the one node %s", tc.name, f.nodes, tc.top)
		}
		f := o.cut(500)
		if len(f.nodes) < 2 || len(f.nodes) > 500 {
			t.Fatalf("%s: room 500 gives %d nodes", tc.name, len(f.nodes))
		}
		for _, n := range f.nodes {
			if !n.parent.IsValid() {
				t.Fatalf("%s: at room 500 the top node %v is still folded", tc.name, n.prefix)
			}
		}
	}
}

// A count of net-large's size builds its order and cuts it quickly: once per count, per zoom.
func BenchmarkFold(b *testing.B) {
	eps, pk := foldEps(6000, 4)
	b.Run("tree", func(b *testing.B) {
		for b.Loop() {
			foldTree(eps, pk)
		}
	})
	o := foldTree(eps, pk)
	b.Run("cut", func(b *testing.B) {
		for b.Loop() {
			o.cut(282)
		}
	})
}
