package detect

import (
	"math"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Detectors over the engine's per-flow facts (D196 §2.1): what kinds of packet each way of a flow
// sent, its TTL range and its TCP health. The Seen bits mean different things for TCP and ICMP,
// so every test here checks the protocol first.

const fragBits = engine.SeenFragment | engine.SeenLaterFragment

// sides gives the Seen bits of f's opener and of the side it reached, fragment bits dropped.
func (in *input) sides(f engine.FlowID) (o, r uint16) {
	op := in.opener(f)
	d := &in.facts[f].Dir
	return d[op].Seen &^ fragBits, d[1-op].Seen &^ fragBits
}

// handshake classifies a TCP flow by its handshake: attempt, the opener sent a SYN; completed,
// the opener went on after the SYN (a pure ACK, or data or FIN not on the SYN itself), whether or
// not the SYN-ACK was seen (it may have taken another path); failed, the opener sent nothing more
// and no SYN-ACK came back; halfOpen, a SYN-ACK came back and the opener sent nothing more (a SYN
// scan's own RST after the SYN-ACK is not one).
func (in *input) handshake(f engine.FlowID) (attempt, failed, completed, halfOpen bool) {
	if in.flows[f].Proto != engine.ProtoTCP {
		return
	}
	o, r := in.sides(f)
	if o&engine.SeenSYN == 0 {
		return
	}
	switch {
	case o&engine.SeenACKOnly != 0, o&(engine.SeenData|engine.SeenFIN) != 0 && in.pastSYN(f):
		return true, false, true, false
	case r&engine.SeenSYNACK == 0:
		return true, true, false, false
	}
	return true, false, false, o&engine.SeenRST == 0
}

// pastSYN reports whether f's opener sent packets besides its SYNs and RSTs: a SYN can carry data
// or FIN itself (#68). Past 255 the engine stops counting them, and they can't be told apart.
func (in *input) pastSYN(f engine.FlowID) bool {
	op := in.opener(f)
	d := &in.facts[f].Dir[op]
	return d.SYNs < 255 && d.RSTs < 255 && in.totals[f][op].Packets > int64(d.SYNs)+int64(d.RSTs)
}

// established reports whether f is a TCP connection that got going: its handshake completed, or
// it was open before the capture began (no SYN either way, data both ways).
func (in *input) established(f engine.FlowID) bool {
	if in.flows[f].Proto != engine.ProtoTCP {
		return false
	}
	if _, _, completed, _ := in.handshake(f); completed {
		return true
	}
	o, r := in.sides(f)
	return (o|r)&engine.SeenSYN == 0 && o&r&engine.SeenData != 0
}

// conns finds, per service (a host and TCP port), SYN floods, failed connections, half-open
// connections and reset-heavy services. A flood's failed and half-open connections are the
// flood's, so a flooded service gets no conn.failed or conn.half-open finding.
func (r *run) conns() {
	in := r.in
	ids := in.flowsWhere(func(fl engine.Flow) bool { return fl.Proto == engine.ProtoTCP })
	keep := ids[:0]
	for _, f := range ids {
		if attempt, _, _, _ := in.handshake(f); attempt || in.established(f) {
			keep = append(keep, f)
		}
	}
	stamp := make([]uint32, len(in.endpoints))
	var gen uint32
	sources := func(g []engine.FlowID) int64 {
		gen++
		return int64(distinct(g, func(f engine.FlowID) int { return int(in.src(f)) }, stamp, gen))
	}
	service := func(f engine.FlowID) uint64 { _, dst, port := in.ends(f); return uint64(dst)<<16 | uint64(port) }
	groups(in, keep, service, func(g []engine.FlowID) {
		var attempts, failed, halfOpen, established, resets []engine.FlowID
		for _, f := range g {
			a, fl, _, h := in.handshake(f)
			if a {
				attempts = append(attempts, f)
			}
			if fl {
				failed = append(failed, f)
			}
			if h {
				halfOpen = append(halfOpen, f)
			}
			if in.established(f) {
				established = append(established, f)
				// Only the service's RSTs: clients commonly end connections with one (D209(2)).
				if in.facts[f].Dir[1-in.opener(f)].Seen&engine.SeenRST != 0 {
					resets = append(resets, f)
				}
			}
		}
		dst := in.dst(g[0])
		subject := engine.Selection{Endpoints: []engine.EndpointID{dst}}
		port := int64(in.port(g[0]))
		if !r.synFlood(attempts, subject, port, sources) {
			if need := r.s.get("conn.failed", "attempts"); len(failed) > 0 && float64(len(failed)) >= need &&
				float64(len(failed)) >= r.s.get("conn.failed", "failed")/100*float64(len(attempts)) {
				refused := int64(0)
				for _, f := range failed {
					if in.refused(f) {
						refused++
					}
				}
				r.add(finding{kind: "conn.failed", grade: gradeBy(float64(len(failed)), need), subject: subject, members: failed,
					spans: []engine.Window{in.spanOf(failed)}, weight: int64(len(failed)),
					nums: []num{{nFlows, int64(len(failed))}, {nCount, int64(len(attempts))}, {nShare, ppm(int64(len(failed)), int64(len(attempts)))},
						{nUnanswered, ppm(int64(len(failed))-refused, int64(len(failed)))}, {nPort, port}, {nSources, sources(failed)}}})
			}
			if need := r.s.get("conn.half-open", "flows"); len(halfOpen) > 0 && float64(len(halfOpen)) >= need {
				r.add(finding{kind: "conn.half-open", grade: gradeBy(float64(len(halfOpen)), need), subject: subject, members: halfOpen,
					spans: []engine.Window{in.spanOf(halfOpen)}, weight: int64(len(halfOpen)),
					nums: []num{{nFlows, int64(len(halfOpen))}, {nCount, int64(len(attempts))}, {nPort, port}, {nSources, sources(halfOpen)}}})
			}
		}
		if need := r.s.get("conn.resets", "flows"); len(resets) > 0 && float64(len(established)) >= need &&
			float64(len(resets)) >= r.s.get("conn.resets", "resets")/100*float64(len(established)) {
			r.add(finding{kind: "conn.resets", grade: gradeBy(float64(len(resets)), need), subject: subject, members: resets,
				spans: []engine.Window{in.spanOf(resets)}, weight: int64(len(resets)),
				nums: []num{{nFlows, int64(len(resets))}, {nCount, int64(len(established))}, {nShare, ppm(int64(len(resets)), int64(len(established)))}, {nPort, port}}})
		}
	})
}

// synFlood finds runs of seconds in which a service got at least rate new connection attempts
// each, for long enough, most never completed (conn.syn-flood). attempts are in time order.
func (r *run) synFlood(attempts []engine.FlowID, subject engine.Selection, port int64, sources func([]engine.FlowID) int64) bool {
	const kind = "conn.syn-flood"
	in, s := r.in, r.s
	rate, inc := int(s.get(kind, "rate")), s.get(kind, "incomplete")/100
	need := int(math.Ceil(s.get(kind, "seconds")))
	if len(attempts) < rate*need {
		return false
	}
	second := func(f engine.FlowID) int64 { return int64((in.times[f].First - in.span.Start) / time.Second) }
	var members []engine.FlowID
	var spans []engine.Window
	peak, secsIn, incomplete := 0, 0, 0
	type runOf struct{ from, to, n, peak int }
	var cur runOf
	var lastSec int64
	end := func() {
		if cur.n < need {
			return
		}
		ms := attempts[cur.from:cur.to]
		k := 0
		for _, f := range ms {
			if _, _, completed, _ := in.handshake(f); !completed {
				k++
			}
		}
		if float64(k) < inc*float64(len(ms)) {
			return
		}
		members = append(members, ms...)
		spans = append(spans, span(in.times[ms[0]].First, in.times[ms[len(ms)-1]].First))
		peak, secsIn, incomplete = max(peak, cur.peak), secsIn+cur.n, incomplete+k
	}
	for i := 0; i < len(attempts); {
		b, j := second(attempts[i]), i+1
		for j < len(attempts) && second(attempts[j]) == b {
			j++
		}
		switch {
		case j-i < rate:
			end()
			cur = runOf{}
		case cur.n > 0 && b == lastSec+1:
			cur.to, cur.n, cur.peak = j, cur.n+1, max(cur.peak, j-i)
		default:
			end()
			cur = runOf{i, j, 1, j - i}
		}
		lastSec, i = b, j
	}
	end()
	if len(members) == 0 {
		return false
	}
	r.add(finding{kind: kind, grade: gradeBy(float64(peak), float64(rate)), subject: subject, members: members, spans: spans, weight: int64(peak),
		nums: []num{{nPeak, int64(peak)}, {nDuration, int64(secsIn) * int64(time.Second)}, {nShare, ppm(int64(incomplete), int64(len(members)))},
			{nPort, port}, {nSources, sources(members)}}})
	return true
}

// oddFlags finds sources of TCP probes no ordinary stack sends (scan.odd-flags): no flags, FIN
// without ACK, FIN+PSH+URG, SYN+FIN, other flag sets without ACK, or a lone ACK with no
// connection; without data, and answered by RST or nothing. Connections open before the capture
// began carry data both ways and are left out.
func (r *run) oddFlags() {
	const kind = "scan.odd-flags"
	const odd = engine.SeenNull | engine.SeenXmas | engine.SeenSYNFIN | engine.SeenOddNoACK | engine.SeenFINNoACK
	in := r.in
	var ids []engine.FlowID
	for i := range in.flows {
		f := engine.FlowID(i)
		if in.flows[i].Proto != engine.ProtoTCP {
			continue
		}
		o, back := in.sides(f)
		if o&engine.SeenData == 0 && back&^engine.SeenRST == 0 && (o&odd != 0 || o == engine.SeenACKOnly) {
			ids = append(ids, f)
		}
	}
	need := r.s.get(kind, "flows")
	stamp := make([]uint32, len(in.endpoints))
	var gen uint32
	groups(in, ids, func(f engine.FlowID) uint64 { return uint64(in.src(f)) }, func(g []engine.FlowID) {
		if float64(len(g)) < need {
			return
		}
		var seen uint16
		for _, f := range g {
			o, _ := in.sides(f)
			seen |= o & (odd | engine.SeenACKOnly)
		}
		gen++
		hosts := distinct(g, func(f engine.FlowID) int { return int(in.dst(f)) }, stamp, gen)
		r.add(finding{kind: kind, grade: gradeBy(float64(len(g)), need), subject: engine.Selection{Endpoints: []engine.EndpointID{in.src(g[0])}},
			members: g, spans: []engine.Window{in.spanOf(g)}, weight: int64(len(g)),
			nums: []num{{nFlows, int64(len(g))}, {nHosts, int64(hosts)}, {nReason, int64(seen)}}})
	})
}

// pings finds ping sweeps (scan.ping): one source sending echo requests to many hosts within the
// window.
func (r *run) pings() {
	const kind = "scan.ping"
	in, s := r.in, r.s
	need, win := int(s.get(kind, "hosts")), secs(s.get(kind, "seconds"))
	asker := make([]int8, len(in.flows)) // which side sent the echo requests
	var ids []engine.FlowID
	for i := range in.flows {
		if in.flows[i].Proto != engine.ProtoICMP {
			continue
		}
		d := &in.facts[i].Dir
		switch {
		case d[0].Seen&engine.SeenEchoRequest != 0:
			asker[i] = 0
		case d[1].Seen&engine.SeenEchoRequest != 0:
			asker[i] = 1
		default:
			continue
		}
		ids = append(ids, engine.FlowID(i))
	}
	end := func(f engine.FlowID, side int8) engine.EndpointID {
		if side == 0 {
			return in.flows[f].A
		}
		return in.flows[f].B
	}
	host := func(f engine.FlowID) int { return int(end(f, 1-asker[f])) }
	counts := make([]int32, len(in.endpoints))
	stamp := make([]uint32, len(in.endpoints))
	var gen uint32
	groups(in, ids, func(f engine.FlowID) uint64 { return uint64(end(f, asker[f])) }, func(g []engine.FlowID) {
		gen++
		n := distinct(g, host, stamp, gen)
		if n < need {
			return
		}
		res := in.slide(g, host, counts, win, need, 0)
		if res.peak == 0 {
			return
		}
		silent := int64(0)
		for _, f := range res.members {
			if in.facts[f].Dir[1-asker[f]].Seen&engine.SeenEchoReply == 0 {
				silent++
			}
		}
		r.add(finding{kind: kind, grade: gradeBy(float64(res.peak), float64(need)), subject: engine.Selection{Endpoints: []engine.EndpointID{end(g[0], asker[g[0]])}},
			members: res.members, spans: res.hits, weight: int64(res.peak),
			nums: []num{{nHosts, int64(res.peak)}, {nWindow, int64(res.peakWin.End - res.peakWin.Start)}, {nTotalHosts, int64(n)},
				{nUnanswered, ppm(silent, int64(len(res.members)))}}})
	})
}

// routerAdverts finds router advertisements from more than one source (icmp-msg.router-adv).
func (r *run) routerAdverts() {
	const kind = "icmp-msg.router-adv"
	in := r.in
	var srcs []engine.EndpointID
	var ms []engine.FlowID
	for i := range in.flows {
		fl := &in.flows[i]
		if fl.Proto != engine.ProtoICMP {
			continue
		}
		d := &in.facts[i].Dir
		a, b := d[0].Seen&engine.SeenRouterAdvert != 0, d[1].Seen&engine.SeenRouterAdvert != 0
		if a {
			srcs = append(srcs, fl.A)
		}
		if b {
			srcs = append(srcs, fl.B)
		}
		if a || b {
			ms = append(ms, engine.FlowID(i))
		}
	}
	srcs = sortedIDs(srcs)
	if len(srcs) < int(r.s.get(kind, "sources")) {
		return
	}
	r.add(finding{kind: kind, grade: medium, subject: engine.Selection{Endpoints: srcs[:min(len(srcs), maxIDs)]}, members: ms,
		spans: []engine.Window{in.spanOf(ms)}, weight: int64(len(srcs)), nums: []num{{nSources, int64(len(srcs))}}})
}

// ttls finds TCP connections one way of which arrived with widely varying TTLs (header.ttl):
// a route change, or packets injected by someone else, often RSTs. ICMP is left out: traceroute
// raises the TTL on purpose.
func (r *run) ttls() {
	const kind = "header.ttl"
	in := r.in
	need := r.s.get(kind, "spread")
	for i := range in.flows {
		if in.flows[i].Proto != engine.ProtoTCP {
			continue
		}
		side, spread := -1, 0
		for d := range 2 {
			x := &in.facts[i].Dir[d]
			if in.totals[i][d].Packets > 0 && int(x.TTLMax)-int(x.TTLMin) > spread && ttlTells(x) {
				side, spread = d, int(x.TTLMax)-int(x.TTLMin)
			}
		}
		if side < 0 || float64(spread) < need {
			continue
		}
		x := &in.facts[i].Dir[side]
		nums := []num{{nSide, int64(side)}, {nMin, int64(x.TTLMin)}, {nMax, int64(x.TTLMax)}, {nPackets, in.totals[i][side].Packets}}
		if x.Seen&engine.SeenRST != 0 {
			nums = append(nums, num{nRSTMin, int64(x.RSTTTLMin)}, num{nRSTMax, int64(x.RSTTTLMax)})
		}
		f := engine.FlowID(i)
		r.add(finding{kind: kind, grade: gradeBy(float64(spread), need), subject: engine.Selection{Flows: []engine.FlowID{f}}, members: []engine.FlowID{f},
			spans: []engine.Window{span(in.times[i].First, in.times[i].Last)}, weight: int64(spread), nums: nums})
	}
}

// initialTTL is the usual starting TTL a value comes from: 64, 128 or 255.
func initialTTL(v uint8) int {
	switch {
	case v <= 64:
		return 64
	case v <= 128:
		return 128
	}
	return 255
}

// ttlTells reports whether one way's TTL range is worth a finding (D184(1)): its packets all start
// from one initial TTL (the path changed under the connection), or its RSTs all start from 255
// and its other packets don't (a firewall or router sent them: hosts rarely start there). Other
// mixes are mostly two hosts behind one NAT reusing a port pair, which a flow that never expires
// joins into one; the facts don't keep the TTLs of a way's other packets apart from its RSTs'.
func ttlTells(x *engine.DirFacts) bool {
	lo, hi := initialTTL(x.TTLMin), initialTTL(x.TTLMax)
	if lo == hi {
		return true
	}
	return x.Seen&engine.SeenRST != 0 && initialTTL(x.RSTTTLMin) == 255 && lo != 255
}

// health finds TCP connections with many segments resent or out of order, zero windows or
// duplicate ACKs one way (health.*), unless the capture holds repeated or reordered packets
// that would fake them (HealthReliable). Each finding is the flow's worse way.
func (r *run) health() {
	in, s := r.in, r.s
	if !healthReliable(in.stats, in.tcpPackets()) {
		return
	}
	resent, resentShare := s.get("health.resent", "segments"), s.get("health.resent", "share")/100
	zero, dup := s.get("health.zero-window", "packets"), s.get("health.dup-ack", "packets")
	for i := range in.flows {
		if in.flows[i].Proto != engine.ProtoTCP {
			continue
		}
		h := &in.facts[i].Health
		f := engine.FlowID(i)
		one := func(kind string, need float64, count func(d int) (uint16, bool)) {
			side, best := -1, uint16(0)
			for d := range 2 {
				if n, ok := count(d); ok && float64(n) >= need && n > best {
					side, best = d, n
				}
			}
			if side < 0 {
				return
			}
			pk := in.totals[i][side].Packets
			r.add(finding{kind: kind, grade: gradeBy(float64(best), need), subject: engine.Selection{Flows: []engine.FlowID{f}}, members: []engine.FlowID{f},
				spans: []engine.Window{span(in.times[i].First, in.times[i].Last)}, weight: int64(best),
				nums: []num{{nCount, int64(best)}, {nPackets, pk}, {nShare, ppm(int64(best), pk)}, {nSide, int64(side)}}})
		}
		// Resent needs the other way to have answered (a SYN-ACK, an ACK or data): SYNs sent
		// again to no one are a failed connection's or a flood's, not the network's (D185(4)).
		one("health.resent", resent, func(d int) (uint16, bool) {
			answered := in.facts[i].Dir[1-d].Seen&(engine.SeenSYNACK|engine.SeenACKOnly|engine.SeenData) != 0
			return h[d].Resent, answered && float64(h[d].Resent) >= resentShare*float64(in.totals[i][d].Packets)
		})
		one("health.zero-window", zero, func(d int) (uint16, bool) { return h[d].ZeroWindow, true })
		one("health.dup-ack", dup, func(d int) (uint16, bool) { return h[d].DupACK, true })
	}
}

// HealthReliable reports whether c's TCP health counts can be trusted: few packets out of time
// order and few TCP packets captured twice (context.out-of-order and context.repeats at their
// defaults). The Flows pane flags the health columns when it is false. Until indexing has ended
// it is true: there is nothing to judge yet.
func HealthReliable(c *engine.Capture) bool {
	totals, _ := c.FlowTotals()
	flows := c.Flows()
	if totals == nil || len(totals) != len(flows) {
		return true
	}
	return healthReliable(c.Stats(), tcpPackets(flows, totals))
}

func healthReliable(s engine.Stats, tcp int64) bool {
	return float64(s.Backwards) < defaultOf("context.out-of-order", "share")/100*float64(max(s.IP, 1)) &&
		float64(s.Repeats) < defaultOf("context.repeats", "share")/100*float64(max(tcp, 1))
}

func tcpPackets(flows []engine.Flow, totals [][2]engine.Bucket) (n int64) {
	for i := range flows {
		if flows[i].Proto == engine.ProtoTCP {
			n += totals[i][0].Packets + totals[i][1].Packets
		}
	}
	return n
}

func (in *input) tcpPackets() int64 { return tcpPackets(in.flows, in.totals) }

func defaultOf(kind, key string) float64 {
	for _, t := range detectors[byName[kind]].Thresholds {
		if t.Key == key {
			return t.Default
		}
	}
	panic("detect: no threshold " + kind + " " + key)
}

// timeOrder finds a capture with many packets timestamped before the one before them
// (context.out-of-order) or captured twice (context.repeats): rates and TCP health are then off.
func (r *run) timeOrder() {
	in, st := r.in, r.in.stats
	if st.IP > 0 && float64(st.Backwards) >= r.s.get("context.out-of-order", "share")/100*float64(st.IP) {
		r.add(finding{kind: "context.out-of-order", grade: low, spans: []engine.Window{in.span},
			nums: []num{{nPackets, st.Backwards}, {nShare, ppm(st.Backwards, st.IP)}}})
	}
	if tcp := in.tcpPackets(); tcp > 0 && float64(st.Repeats) >= r.s.get("context.repeats", "share")/100*float64(tcp) {
		r.add(finding{kind: "context.repeats", grade: low, spans: []engine.Window{in.span},
			nums: []num{{nPackets, st.Repeats}, {nShare, ppm(st.Repeats, tcp)}}})
	}
}
