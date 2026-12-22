package detect

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// minSample is the fewest values a relative threshold needs; below it the fixed one alone
// decides and the finding says so (T2).
const minSample = 10

// spanOf is the time from the first to the last packet of ids.
func (in *input) spanOf(ids []engine.FlowID) engine.Window {
	first, last := in.times[ids[0]].First, in.times[ids[0]].Last
	for _, f := range ids[1:] {
		first, last = min(first, in.times[f].First), max(last, in.times[f].Last)
	}
	return span(first, last)
}

// tupleKey orders flows by opener, the host reached, protocol and port. Endpoint IDs are below
// the table cap (2^20, D34), so 20 bits each are enough.
func (in *input) tupleKey(f engine.FlowID) uint64 {
	src, dst, port := in.ends(f)
	return uint64(src)<<44 | uint64(dst)<<24 | uint64(in.flows[f].Proto)<<16 | uint64(port)
}

func convOf(in *input, f engine.FlowID) engine.Selection {
	return engine.Selection{Conversations: []engine.ConversationID{in.flows[f].Conv}}
}

// from says which end of f's conversation opened f, so a finding joined from both ways names the
// one its numbers are about (#95).
func (in *input) from(f engine.FlowID) num {
	if in.src(f) == in.convs[in.flows[f].Conv].A {
		return num{nFrom, 0}
	}
	return num{nFrom, 1}
}

// repeated finds many small, similar TCP connections from one source to one service within a
// window (conn.repeated). Most must be answered: unanswered ones are a scan's or a failure's.
func (r *run) repeated() {
	const kind = "conn.repeated"
	in, s := r.in, r.s
	need, maxPk, sim, win := int(s.get(kind, "flows")), int64(s.get(kind, "packets")), s.get(kind, "similar")/100, secs(s.get(kind, "seconds"))
	ids := in.flowsWhere(func(f engine.Flow) bool { return f.Proto == engine.ProtoTCP })
	ids = slices.DeleteFunc(ids, func(f engine.FlowID) bool { return in.packets(f) > maxPk })
	groups(in, ids, in.tupleKey, func(g []engine.FlowID) {
		if len(g) < need {
			return
		}
		sizes := make([]int64, len(g))
		for i, f := range g {
			sizes[i] = in.bytes(f)
		}
		med := median(sizes)
		lo, hi := float64(med)*(1-sim), float64(med)*(1+sim)
		alike := slices.DeleteFunc(slices.Clone(g), func(f engine.FlowID) bool {
			b := float64(in.bytes(f))
			return b < lo || b > hi
		})
		if len(alike) < need || 2*in.unansweredOf(alike) > int64(len(alike)) {
			return
		}
		best, l := 0, 0
		var within time.Duration // the busiest window's length
		var hits []engine.Window
		for i, f := range alike {
			for in.times[f].First-in.times[alike[l]].First > win {
				l++
			}
			if n := i - l + 1; n >= need {
				if n > best {
					best, within = n, in.times[f].First-in.times[alike[l]].First
				}
				hits = append(hits, span(in.times[alike[l]].First, in.times[f].Last))
			}
		}
		if best == 0 {
			return
		}
		r.add(finding{kind: kind, grade: min(gradeBy(float64(best), float64(need)), medium), subject: convOf(in, g[0]),
			members: alike, spans: hits, weight: int64(best),
			nums: []num{{nFlows, int64(best)}, {nBytes, med}, {nPort, int64(in.port(g[0]))}, {nWindow, int64(within)}, in.from(g[0])}})
	})
}

// fan finds endpoints exchanging traffic with far more peers than the capture's others: peers
// they contacted (outlier.fan-out) or peers that contacted them (outlier.fan-in). Only answered
// flows count, so a scan's unanswered probes are left to the scan detectors.
func (r *run) fan() {
	in := r.in
	opened := make([]uint8, len(in.convs)) // bit 0: the conversation's A opened an answered flow; bit 1: its B
	for i := range in.flows {
		f := engine.FlowID(i)
		if !in.answered(f) || in.fragments(f) {
			continue
		}
		c := in.flows[i].Conv
		if in.src(f) == in.convs[c].A {
			opened[c] |= 1
		} else {
			opened[c] |= 2
		}
	}
	out, inn := make([]int64, len(in.endpoints)), make([]int64, len(in.endpoints))
	for c, m := range opened {
		cv := &in.convs[c]
		if m&1 != 0 {
			out[cv.A]++
			inn[cv.B]++
		}
		if m&2 != 0 {
			out[cv.B]++
			inn[cv.A]++
		}
	}
	r.fanKind("outlier.fan-out", out, in.src, medium)
	r.fanKind("outlier.fan-in", inn, in.dst, low)
}

// ownHostShare is the share of a capture's conversations (ppm) an endpoint must be in to be the
// capture's own host for fan-out and fan-in (D209(1)): 80 %.
const ownHostShare = 800_000

func (r *run) fanKind(kind string, peers []int64, side func(engine.FlowID) engine.EndpointID, top grade) {
	in, s := r.in, r.s
	var nonzero []int64
	for _, p := range peers {
		if p > 0 {
			nonzero = append(nonzero, p)
		}
	}
	med := median(nonzero)
	need, fallback := s.get(kind, "peers"), int64(1)
	if len(nonzero) >= minSample {
		need, fallback = max(need, s.get(kind, "factor")*float64(med)), 0
	}
	flagged := map[engine.EndpointID][]engine.FlowID{} // keyed by the few flagged IDs only
	for e, p := range peers {
		if float64(p) >= need {
			flagged[engine.EndpointID(e)] = nil
		}
	}
	if len(flagged) == 0 {
		return
	}
	for i := range in.flows {
		f := engine.FlowID(i)
		if ms, ok := flagged[side(f)]; ok && in.answered(f) && !in.fragments(f) {
			flagged[side(f)] = append(ms, f)
		}
	}
	convsOf := map[engine.EndpointID]int64{}
	for _, cv := range in.convs {
		for _, e := range []engine.EndpointID{cv.A, cv.B} {
			if _, ok := flagged[e]; ok {
				convsOf[e]++
			}
		}
	}
	for e, ms := range flagged {
		g := min(gradeBy(float64(peers[e]), need), top)
		nums := []num{{nPeers, peers[e]}, {nMedian, med}, {nFallback, fallback}}
		// An endpoint in nearly every conversation is the capture's own host (or the one it was
		// taken for): its fan is the capture's shape, so it is said and graded low (D209(1)).
		if share := ppm(convsOf[e], int64(len(in.convs))); share >= ownHostShare {
			g, nums = low, append(nums, num{nOwnHost, share})
		}
		r.add(finding{kind: kind, grade: g, subject: engine.Selection{Endpoints: []engine.EndpointID{e}},
			members: ms, spans: []engine.Window{in.spanOf(ms)}, weight: peers[e], nums: nums})
	}
}

// beacons finds connections from one source to one host:port starting at evenly spaced times
// (beacon.connection). Periodic traffic is common (updates, telemetry), so it says how regular,
// graded low unless it repeats many times. Announcements to a broadcast or multicast address
// (SSDP, mDNS) are left out: a group can't be the far end of a beacon (D208(1)).
func (r *run) beacons() {
	const kind = "beacon.connection"
	in, s := r.in, r.s
	need, minGap, jit := int(s.get(kind, "flows")), secs(s.get(kind, "seconds")), s.get(kind, "jitter")/100
	ids := in.flowsWhere(func(f engine.Flow) bool { return f.Proto == engine.ProtoTCP || f.Proto == engine.ProtoUDP })
	groups(in, ids, in.tupleKey, func(g []engine.FlowID) {
		if len(g) < need || isGroup(in.endpoints[in.dst(g[0])].Addr) {
			return
		}
		gaps := make([]int64, len(g)-1)
		for i := range gaps {
			gaps[i] = int64(in.times[g[i+1]].First - in.times[g[i]].First)
		}
		med := median(slices.Clone(gaps))
		if time.Duration(med) < minGap {
			return
		}
		within, devs := 0, make([]int64, len(gaps))
		for i, d := range gaps {
			devs[i] = max(d-med, med-d)
			if float64(devs[i]) <= jit*float64(med) {
				within++
			}
		}
		if within*5 < len(gaps)*4 { // fewer than 80 % of the gaps regular
			return
		}
		g2 := low
		if len(g) >= 4*need {
			g2 = medium
		}
		r.add(finding{kind: kind, grade: g2, subject: convOf(in, g[0]), members: g, spans: []engine.Window{in.spanOf(g)}, weight: int64(len(g)),
			nums: []num{{nFlows, int64(len(g))}, {nInterval, med}, {nJitter, ppm(median(devs), med)}, {nPort, int64(in.port(g[0]))}, in.from(g[0])}})
	})
}

// longLived finds flows lasting nearly the whole capture, or over an hour (pattern.long-lived).
func (r *run) longLived() {
	const kind = "pattern.long-lived"
	in, s := r.in, r.s
	whole := in.span.End - in.span.Start
	need, minDur := s.get(kind, "share")/100, secs(s.get(kind, "seconds"))
	for i := range in.flows {
		t := in.times[i]
		d := t.Last - t.First
		if float64(d) >= need*float64(whole) && d >= minDur {
			f := engine.FlowID(i)
			r.add(finding{kind: kind, grade: low, subject: engine.Selection{Flows: []engine.FlowID{f}}, members: []engine.FlowID{f},
				spans: []engine.Window{span(t.First, t.Last)}, weight: int64(d),
				nums: []num{{nDuration, int64(d)}, {nShare, ppm(int64(d), int64(whole))}, {nPackets, in.packets(f)}}})
		}
	}
}

var amplifierPorts = []uint16{19, 53, 123, 161, 389, 1900, 11211}

// amplification finds destinations receiving far more bytes from UDP amplifier ports than they
// sent to them (pattern.amplification).
func (r *run) amplification() {
	const kind = "pattern.amplification"
	in, s := r.in, r.s
	fac, minBack := s.get(kind, "factor"), int64(s.get(kind, "bytes"))
	type side struct {
		f      engine.FlowID
		victim engine.EndpointID
		amp    engine.EndpointID
		back   int64 // from the amplifier
		sent   int64 // to it
	}
	var sides []side
	for i := range in.flows {
		fl := &in.flows[i]
		if fl.Proto != engine.ProtoUDP {
			continue
		}
		aAmp, bAmp := slices.Contains(amplifierPorts, fl.APort), slices.Contains(amplifierPorts, fl.BPort)
		t := in.totals[i]
		switch {
		case aAmp && !bAmp:
			sides = append(sides, side{engine.FlowID(i), fl.B, fl.A, t[0].Bytes, t[1].Bytes})
		case bAmp && !aAmp:
			sides = append(sides, side{engine.FlowID(i), fl.A, fl.B, t[1].Bytes, t[0].Bytes})
		}
	}
	slices.SortFunc(sides, func(a, b side) int { return cmp.Or(cmp.Compare(a.victim, b.victim), cmp.Compare(a.f, b.f)) })
	for i := 0; i < len(sides); {
		j := i
		var back, sent int64
		var ms []engine.FlowID
		var amps []engine.EndpointID
		for j < len(sides) && sides[j].victim == sides[i].victim {
			back, sent = back+sides[j].back, sent+sides[j].sent
			ms = append(ms, sides[j].f)
			amps = append(amps, sides[j].amp)
			j++
		}
		if back >= minBack && float64(back) >= fac*float64(sent) {
			r.add(finding{kind: kind, grade: gradeBy(float64(back), float64(minBack)), subject: engine.Selection{Endpoints: []engine.EndpointID{sides[i].victim}},
				members: ms, spans: []engine.Window{in.spanOf(ms)}, weight: back,
				nums: []num{{nBytesBack, back}, {nBytes, sent}, {nSources, int64(len(sortedIDs(amps)))}}})
		}
		i = j
	}
}

var dnsPorts = []uint16{53, 853} // not mDNS's 5353: service discovery, its records large by nature (D209(3))

// dnsVolume finds sources sending far more on the DNS ports than the others, or unusually large
// queries (pattern.dns-volume). By port number only (D6): nothing is decoded.
func (r *run) dnsVolume() {
	const kind = "pattern.dns-volume"
	in, s := r.in, r.s
	pk, by := make([]int64, len(in.endpoints)), make([]int64, len(in.endpoints))
	for i := range in.flows {
		fl := &in.flows[i]
		t := in.totals[i]
		switch {
		case slices.Contains(dnsPorts, fl.BPort): // A is the client
			pk[fl.A] += t[0].Packets
			by[fl.A] += t[0].Bytes
		case slices.Contains(dnsPorts, fl.APort):
			pk[fl.B] += t[1].Packets
			by[fl.B] += t[1].Bytes
		}
	}
	var nonzero []int64
	for _, p := range pk {
		if p > 0 {
			nonzero = append(nonzero, p)
		}
	}
	med := median(nonzero)
	need, fallback := s.get(kind, "packets"), int64(1)
	if len(nonzero) >= minSample {
		need, fallback = max(need, s.get(kind, "factor")*float64(med)), 0
	}
	size := s.get(kind, "size")
	isBig := func(e int) bool { return pk[e] >= 100 && float64(by[e]/pk[e]) >= size }
	flagged := map[engine.EndpointID][]engine.FlowID{} // keyed by the flagged sources only
	for e, p := range pk {
		if p > 0 && (float64(p) >= need || isBig(e)) {
			flagged[engine.EndpointID(e)] = nil
		}
	}
	if len(flagged) == 0 {
		return
	}
	// One pass over the flows gives every flagged source its own (#71).
	for i := range in.flows {
		fl := &in.flows[i]
		a, b := slices.Contains(dnsPorts, fl.BPort), slices.Contains(dnsPorts, fl.APort) // A asks, B asks
		if ms, ok := flagged[fl.A]; ok && a {
			flagged[fl.A] = append(ms, engine.FlowID(i))
		}
		if ms, ok := flagged[fl.B]; ok && b && !(a && fl.A == fl.B) {
			flagged[fl.B] = append(ms, engine.FlowID(i))
		}
	}
	for e, p := range pk {
		id := engine.EndpointID(e)
		ms, ok := flagged[id]
		if !ok {
			continue
		}
		mean, big := by[e]/p, isBig(e)
		g := gradeBy(float64(p), need)
		if big {
			g = max(g, medium)
		}
		r.add(finding{kind: kind, grade: min(g, medium), subject: engine.Selection{Endpoints: []engine.EndpointID{id}}, members: ms,
			spans: []engine.Window{in.spanOf(ms)}, weight: p,
			nums: []num{{nPackets, p}, {nBytes, mean}, {nMedian, med}, {nFallback, fallback}}})
	}
}

// dhcpServers finds more than one endpoint sending from UDP 67 to UDP 68 (pattern.dhcp-servers).
func (r *run) dhcpServers() {
	const kind = "pattern.dhcp-servers"
	in := r.in
	var servers []engine.EndpointID
	var ms []engine.FlowID
	for i := range in.flows {
		fl := &in.flows[i]
		if fl.Proto != engine.ProtoUDP {
			continue
		}
		switch {
		case fl.APort == 67 && fl.BPort == 68 && in.totals[i][0].Packets > 0:
			servers = append(servers, fl.A)
		case fl.BPort == 67 && fl.APort == 68 && in.totals[i][1].Packets > 0:
			servers = append(servers, fl.B)
		default:
			continue
		}
		ms = append(ms, engine.FlowID(i))
	}
	servers = sortedIDs(servers)
	if len(servers) < int(r.s.get(kind, "servers")) {
		return
	}
	r.add(finding{kind: kind, grade: medium, subject: engine.Selection{Endpoints: servers[:min(len(servers), maxIDs)]}, members: ms,
		spans: []engine.Window{in.spanOf(ms)}, weight: int64(len(servers)), nums: []num{{nSources, int64(len(servers))}}})
}

// asymmetric ranks the flows sending most in one direction against the other
// (pattern.asymmetric): a ranking, graded low, since uploads and streams do this.
func (r *run) asymmetric() {
	const kind = "pattern.asymmetric"
	in, s := r.in, r.s
	fac, minBytes, top := s.get(kind, "factor"), int64(s.get(kind, "bytes")), int(s.get(kind, "top"))
	type cand struct {
		f     engine.FlowID
		ratio float64
	}
	var cs []cand
	for i := range in.flows {
		t := in.totals[i]
		big, small := max(t[0].Bytes, t[1].Bytes), min(t[0].Bytes, t[1].Bytes)
		if small == 0 || big+small < minBytes || float64(big) < fac*float64(small) {
			continue // a flow with nothing back is a one-sided capture's or a scan's
		}
		cs = append(cs, cand{engine.FlowID(i), float64(big) / float64(small)})
	}
	slices.SortFunc(cs, func(a, b cand) int {
		return cmp.Or(cmp.Compare(b.ratio, a.ratio), cmp.Compare(in.bytes(b.f), in.bytes(a.f)), cmp.Compare(a.f, b.f))
	})
	for _, c := range cs[:min(top, len(cs))] {
		t := in.totals[c.f]
		r.add(finding{kind: kind, grade: low, subject: engine.Selection{Flows: []engine.FlowID{c.f}}, members: []engine.FlowID{c.f},
			spans: []engine.Window{in.spanOf([]engine.FlowID{c.f})}, weight: int64(c.ratio * 1000),
			nums: []num{{nBytes, t[0].Bytes}, {nBytesBack, t[1].Bytes}, {nRatio, int64(c.ratio * 1000)}}})
	}
}

// Why an address is odd as a source (header.odd-address), kept as nReason.
const (
	oddSelf = iota + 1
	oddLoopback
	oddMulticast
	oddBroadcast
	oddReserved
)

var reserved4 = netip.MustParsePrefix("240.0.0.0/4")

func oddSource(a netip.Addr) int {
	switch {
	case a.IsUnspecified(): // 0.0.0.0 and :: are normal before an address is known (DHCP, DAD)
		return 0
	case a.IsLoopback():
		return oddLoopback
	case a.IsMulticast():
		return oddMulticast
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return oddBroadcast
	case a.Is4() && reserved4.Contains(a):
		return oddReserved
	}
	return 0
}

// oddAddresses finds packets sent from a loopback, multicast, broadcast or reserved address, or
// from an address to itself (header.odd-address).
func (r *run) oddAddresses() {
	const kind = "header.odd-address"
	in := r.in
	reason := make([]int, len(in.endpoints))
	ms := map[engine.EndpointID][]engine.FlowID{} // keyed only by odd endpoints, at most the table
	sent := make([]int64, len(in.endpoints))
	note := func(e engine.EndpointID, why int, f engine.FlowID, packets int64) {
		if why == 0 {
			return
		}
		if reason[e] == 0 || why < reason[e] {
			reason[e] = why
		}
		ms[e] = append(ms[e], f)
		sent[e] += packets
	}
	for i := range in.flows {
		fl, f := &in.flows[i], engine.FlowID(i)
		if fl.A == fl.B {
			note(fl.A, oddSelf, f, in.packets(f))
			continue
		}
		if n := in.totals[i][0].Packets; n > 0 {
			note(fl.A, oddSource(in.endpoints[fl.A].Addr), f, n)
		}
		if n := in.totals[i][1].Packets; n > 0 {
			note(fl.B, oddSource(in.endpoints[fl.B].Addr), f, n)
		}
	}
	for e, fs := range ms {
		g := low
		if reason[e] <= oddLoopback {
			g = medium
		}
		r.add(finding{kind: kind, grade: g, subject: engine.Selection{Endpoints: []engine.EndpointID{e}}, members: fs,
			spans: []engine.Window{in.spanOf(fs)}, weight: sent[e], nums: []num{{nReason, int64(reason[e])}, {nFlows, int64(len(fs))}, {nPackets, sent[e]}}})
	}
}

// usualProtos are IP protocols not worth a finding: ICMP, IGMP, TCP, UDP, ICMPv6, OSPF, PIM, VRRP.
var usualProtos = []uint8{1, 2, 6, 17, 41, 47, 50, 51, 58, 89, 103, 112} // with IPv6 in IPv4, GRE, ESP and AH (D184(2))

// ipProtos finds conversations using unusual IP protocols (header.ip-proto), one finding each.
func (r *run) ipProtos() {
	const kind = "header.ip-proto"
	in := r.in
	ids := in.flowsWhere(func(f engine.Flow) bool { return !slices.Contains(usualProtos, f.IPProto) })
	groups(in, ids, func(f engine.FlowID) uint64 { return uint64(in.flows[f].Conv) }, func(g []engine.FlowID) {
		var protos []uint8
		var pk int64
		for _, f := range g {
			protos = append(protos, in.flows[f].IPProto)
			pk += in.packets(f)
		}
		nums := []num{{nFlows, int64(len(g))}, {nPackets, pk}}
		for _, p := range sortedIDs(protos)[:min(len(sortedIDs(protos)), maxNums-len(nums))] {
			nums = append(nums, num{nProto, int64(p)})
		}
		r.add(finding{kind: kind, grade: low, subject: convOf(in, g[0]), members: g, spans: []engine.Window{in.spanOf(g)}, weight: pk, nums: nums})
	})
}

// oneWay finds a capture that saw one direction only (context.one-way): most TCP flows of three
// packets or more went one way only, unanswered SYNs left out. It returns whether it found one, for T3.
func (r *run) oneWay() bool {
	const kind = "context.one-way"
	in := r.in
	var n, none int64
	for i := range in.flows {
		if in.flows[i].Proto == engine.ProtoTCP && in.packets(engine.FlowID(i)) >= 3 && !in.fragments(engine.FlowID(i)) {
			if in.totals[i][1].Packets == 0 { // its A sent the first packet
				if _, failed, _, _ := in.handshake(engine.FlowID(i)); failed {
					continue // SYNs sent again to a host that isn't there say nothing of the capture (#69)
				}
				none++
			}
			n++
		}
	}
	if n < 20 || float64(none) < r.s.get(kind, "share")/100*float64(n) {
		return false
	}
	r.add(finding{kind: kind, grade: low, spans: []engine.Window{in.span}, nums: []num{{nFlows, n}, {nShare, ppm(none, n)}}})
	return true
}

// tableFull says that a table reached its cap (context.table-full): packets after that were
// counted, not indexed (D34).
func (r *run) tableFull() {
	st := r.in.stats
	if st.Untracked == 0 {
		return
	}
	w := r.in.span
	if st.Capped != 0 {
		w = span(max(st.CappedAt, w.Start), w.End)
	}
	r.add(finding{kind: "context.table-full", grade: low, spans: []engine.Window{w},
		nums: []num{{nPackets, st.Untracked}, {nShare, ppm(st.Untracked, st.Frames)}, {nReason, int64(st.Capped)}}})
}
