package detect

import (
	"cmp"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// The MAC kinds (D148(2), D191, D183) read the engine's MAC table: which MAC claimed each address,
// by ARP or IPv6 neighbour discovery, and who asked for which. A finding selects the address's IP
// endpoint when there is one, names its rows of the table and carries their frames, so export
// takes the ARP frames along (D191(1)); one from neighbour discovery also has the ICMPv6 flows its
// endpoints sent those messages in (D191(7)).

// macs runs the four MAC detectors. A capture without a link layer has no table rows.
func (r *run) macs() {
	t := r.in.macs
	if t == nil {
		return
	}
	nd := r.ndFlows()
	for row := range t.Entries {
		r.macEntry(t, row, nd)
	}
	byMAC := map[macKey][]int{} // a sender's entries: the addresses its MAC claimed
	for row, e := range t.Entries {
		for _, b := range e.Bindings {
			k := macKey{e.VLAN, b.MAC}
			byMAC[k] = append(byMAC[k], row)
		}
	}
	for row := range t.Senders {
		s := &t.Senders[row]
		rows := byMAC[macKey{s.VLAN, s.MAC}]
		r.gratuitous(t, row, rows, nd)
		r.sweep(t, row, rows, nd)
	}
}

type macKey struct {
	vlan uint16
	mac  engine.MAC
}

// ndFlows gives each endpoint the ICMP flows in which it sent neighbour solicitations or
// advertisements.
func (r *run) ndFlows() map[engine.EndpointID][]engine.FlowID {
	in := r.in
	out := map[engine.EndpointID][]engine.FlowID{}
	const bits = engine.SeenNeighborSolicit | engine.SeenNeighborAdvert
	for i := range in.flows {
		fl := &in.flows[i]
		if fl.Proto != engine.ProtoICMP {
			continue
		}
		d := &in.facts[i].Dir
		if d[0].Seen&bits != 0 {
			out[fl.A] = append(out[fl.A], engine.FlowID(i))
		}
		if d[1].Seen&bits != 0 && fl.B != fl.A {
			out[fl.B] = append(out[fl.B], engine.FlowID(i))
		}
	}
	return out
}

// ndMembers is the flows the endpoints of sel sent neighbour discovery in, and how many were left
// out. One endpoint's list is shared, never copied, so findings about one address in many VLANs or
// from many MACs cost nothing each; for several endpoints at most maxIDs are gathered (D25).
func ndMembers(nd map[engine.EndpointID][]engine.FlowID, sel engine.Selection) ([]engine.FlowID, int) {
	if len(sel.Endpoints) == 1 {
		return nd[sel.Endpoints[0]], 0
	}
	var ms []engine.FlowID
	more := 0
	for _, e := range sel.Endpoints {
		l := nd[e]
		n := min(len(l), max(maxIDs-len(ms), 0))
		ms = append(ms, l[:n]...)
		more += len(l) - n
	}
	return ms, more
}

// macEntry finds, for one address, two MACs claiming it over the same stretch (mac.two-macs) and
// a MAC first seen after the one before it stopped (mac.change). Bindings are in order of first
// seen, so a pair overlapping by less than the two-macs threshold is a handover.
func (r *run) macEntry(t *engine.MACTable, row int, nd map[engine.EndpointID][]engine.FlowID) {
	e := &t.Entries[row]
	bs := e.Bindings
	if len(bs) < 2 && e.MoreMACs == 0 {
		return
	}
	var sel engine.Selection
	if e.Endpoint != engine.NoEndpoint {
		sel = endpointSel(int(e.Endpoint))
	}
	var members []engine.FlowID
	if e.Addr.Is6() {
		members, _ = ndMembers(nd, sel)
	}
	var msgs int64
	for _, b := range bs {
		msgs += int64(b.Requests) + int64(b.Replies)
	}
	entries := []uint32{uint32(row)}

	need := time.Duration(r.s.get("mac.two-macs", "seconds") * float64(time.Second))
	var both []engine.Window
	var longest time.Duration
	inTwo := make([]bool, len(bs))
	for i := range bs {
		for j := i + 1; j < len(bs); j++ {
			lo, hi := max(bs[i].First, bs[j].First), min(bs[i].Last, bs[j].Last)
			if hi-lo >= need {
				both = append(both, engine.Window{Start: lo, End: hi})
				longest = max(longest, hi-lo)
				inTwo[i], inTwo[j] = true, true
			}
		}
	}
	if len(both) > 0 {
		var lists [][]engine.MACFrame
		var bits int64
		for i, b := range bs {
			if inTwo[i] {
				lists = append(lists, b.Frames)
				bits |= 1 << i
			}
		}
		r.add(finding{kind: "mac.two-macs", grade: gradeBy(float64(longest), float64(need)), subject: sel, members: members, ordered: true,
			spans: both, weight: int64(longest), frames: pickFrames(lists...), macEntries: entries,
			nums: []num{{nCount, int64(len(lists))}, {nWindow, int64(longest)}, {nBindings, bits}}})
	}

	var handovers []engine.Window
	var bits int64 // the bindings of the handovers
	for i := 1; i < len(bs); i++ {
		a, b := &bs[i-1], &bs[i]
		if min(a.Last, b.Last)-max(a.First, b.First) < need {
			handovers = append(handovers, span(min(a.Last, b.First), max(a.Last, b.First)))
			bits |= 3 << (i - 1)
		}
	}
	if len(handovers) == 0 && e.MoreMACs == 0 {
		return
	}
	if len(handovers) == 0 { // only MACs past the four kept came later
		handovers = append(handovers, span(bs[0].First, bs[len(bs)-1].Last))
		bits = 1<<len(bs) - 1
	}
	g := low
	switch {
	case len(bs) >= 4 || e.MoreMACs > 0:
		g = high
	case len(bs) == 3:
		g = medium
	}
	var lists [][]engine.MACFrame
	for i, b := range bs {
		if bits&(1<<i) != 0 {
			lists = append(lists, b.Frames)
		}
	}
	nums := []num{{nCount, int64(len(lists))}, {nBindings, bits}}
	if e.MoreMACs > 0 {
		nums = append(nums, num{nMoreMACs, int64(e.MoreMACs)})
	}
	r.add(finding{kind: "mac.change", grade: g, subject: sel, members: members, ordered: true, spans: handovers, weight: msgs,
		frames: pickFrames(lists...), macEntries: entries, nums: nums})
}

// gratuitous finds a MAC sending many unsolicited announcements (mac.gratuitous): in all, or at a
// rate. The table counts every message a second per sender, not the gratuitous ones alone, so the
// rate holds only when the gratuitous ones reach it too and are at least half the MAC's messages
// (D183(3)).
func (r *run) gratuitous(t *engine.MACTable, row int, rows []int, nd map[engine.EndpointID][]engine.FlowID) {
	const kind = "mac.gratuitous"
	s := &t.Senders[row]
	type claim struct {
		row  int
		grat int64
		b    *engine.MACBinding
	}
	var claims []claim
	var grat, msgs int64
	isND := false
	for _, er := range rows {
		e := &t.Entries[er]
		for i := range e.Bindings {
			if b := &e.Bindings[i]; b.MAC == s.MAC {
				msgs += int64(b.Requests) + int64(b.Replies)
				if b.Gratuitous > 0 {
					grat += int64(b.Gratuitous)
					claims = append(claims, claim{er, int64(b.Gratuitous), b})
					isND = isND || b.ND
				}
			}
		}
	}
	if grat == 0 {
		return
	}
	total, rate := r.s.get(kind, "total"), r.s.get(kind, "rate")
	burst := min(int64(s.PeakPerSecond), grat)
	byTotal, byRate := float64(grat) >= total, float64(burst) >= rate && 2*grat >= msgs
	if !byTotal && !byRate {
		return
	}
	g := low
	if byTotal {
		g = gradeBy(float64(grat), total)
	}
	if byRate {
		g = max(g, gradeBy(float64(burst), rate))
	}
	slices.SortFunc(claims, func(a, b claim) int { return cmp.Or(cmp.Compare(b.grat, a.grat), cmp.Compare(a.row, b.row)) })
	var eps []engine.EndpointID
	var entries []uint32
	for i, c := range claims {
		if ep := t.Entries[c.row].Endpoint; ep != engine.NoEndpoint {
			eps = append(eps, ep)
		}
		if i < maxRows {
			entries = append(entries, uint32(c.row))
		}
	}
	eps = sortedIDs(eps)
	var sel engine.Selection
	if len(eps) > 0 {
		sel.Endpoints = eps[:min(len(eps), maxIDs)]
	}
	var members []engine.FlowID
	var more int
	if isND {
		members, more = ndMembers(nd, sel)
	}
	r.add(finding{kind: kind, grade: g, subject: sel, members: members, ordered: len(sel.Endpoints) == 1, more: more, spans: []engine.Window{span(s.First, s.Last)}, weight: grat,
		frames: pickFrames(s.Frames, claims[0].b.Frames), macEntries: sortedIDs(entries), macSenders: []uint32{uint32(row)},
		nums: []num{{nCount, grat}, {nPeak, int64(s.PeakPerSecond)}, {nHosts, int64(len(claims))}}})
}

// sweep finds a MAC asking for many distinct addresses (mac.sweep). The table counts them over the
// whole capture, so the threshold holds on average over the sender's time from first to last
// message, or the window given if that is shorter (D183(4)): a gateway asking for every host over
// an hour is no sweep.
func (r *run) sweep(t *engine.MACTable, row int, rows []int, nd map[engine.EndpointID][]engine.FlowID) {
	const kind = "mac.sweep"
	s := &t.Senders[row]
	need := r.s.get(kind, "targets")
	if float64(s.PeakNewTargets) < need { // the most addresses first asked for within 60 s
		return
	}
	d := s.Last - s.First
	var eps []engine.EndpointID
	isND := false
	for _, er := range rows {
		e := &t.Entries[er]
		if e.Endpoint != engine.NoEndpoint {
			eps = append(eps, e.Endpoint)
		}
		isND = isND || e.Addr.Is6()
	}
	eps = sortedIDs(eps)
	var sel engine.Selection
	if len(eps) > 0 {
		sel.Endpoints = eps[:min(len(eps), maxIDs)]
	}
	var members []engine.FlowID
	var more int
	if isND {
		members, more = ndMembers(nd, sel)
	}
	var entries []uint32 // the sender's own addresses, so a sweeper without IP traffic is named
	for _, er := range rows[:min(len(rows), maxRows)] {
		entries = append(entries, uint32(er))
	}
	r.add(finding{kind: kind, grade: gradeBy(float64(s.PeakNewTargets), need), subject: sel, members: members, ordered: len(sel.Endpoints) == 1, more: more, spans: []engine.Window{span(s.First, s.Last)},
		weight: int64(s.Targets), frames: pickFrames(s.Frames), macEntries: sortedIDs(entries), macSenders: []uint32{uint32(row)},
		nums: []num{{nHosts, int64(s.Targets)}, {nDuration, int64(d)}, {nCount, int64(s.PeakNewTargets)}, {nPeak, int64(s.PeakPerSecond)}}})
}

// pickFrames takes an even share of maxRows frames from each list, sorted and distinct.
func pickFrames(lists ...[]engine.MACFrame) []uint64 {
	per := maxRows / max(len(lists), 1)
	var out []uint64
	for _, l := range lists {
		for _, f := range l[:min(len(l), per)] {
			if f.Frame > 0 {
				out = append(out, f.Frame)
			}
		}
	}
	out = sortedIDs(out)
	return out[:min(len(out), maxRows)]
}
