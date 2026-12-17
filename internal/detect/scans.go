package detect

import (
	"context"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// run is one detection pass: the input, the settings in effect and the findings so far.
type run struct {
	ctx context.Context
	in  *input
	s   *settings
	out []finding
}

func (r *run) add(f finding) {
	if !r.s.on(f.kind) {
		return
	}
	f.members = sortedIDs(f.members)
	var more int
	f.spans, more = mergeSpans(f.spans)
	if more > 0 {
		f.nums = append(f.nums, num{nSpansMore, int64(more)})
	}
	r.out = append(r.out, f)
}

func secs(v float64) time.Duration { return time.Duration(v * float64(time.Second)) }

// vertical finds port scans (scan.port for TCP, scan.udp for UDP) and their slow form: one
// source reaching many ports on one host. A flow's B is the host reached, since its A sent the
// flow's first packet (D31).
func (r *run) vertical(kind string, proto engine.Proto) {
	in, s := r.in, r.s
	need, win, un := int(s.get(kind, "ports")), secs(s.get(kind, "seconds")), s.get(kind, "unanswered")/100
	slowNeed, slowUn := int(s.get("scan.slow", "ports")), s.get("scan.slow", "unanswered")/100
	ids := in.flowsWhere(func(f engine.Flow) bool { return f.Proto == proto })
	counts, stamp := make([]int32, 1<<16), make([]uint32, 1<<16)
	var gen uint32
	port := func(f engine.FlowID) int { return int(in.flows[f].BPort) }

	type hit struct {
		g     []engine.FlowID
		n     int
		res   slideResult
		isRun bool // reached the count within the window; else a slow scan
	}
	var perPair []int64
	var hits []hit
	groups(in, ids, func(f engine.FlowID) uint64 { return uint64(in.flows[f].A)<<32 | uint64(in.flows[f].B) }, func(g []engine.FlowID) {
		gen++
		n := distinct(g, port, stamp, gen)
		perPair = append(perPair, int64(n))
		if n < min(need, slowNeed) {
			return
		}
		res := in.slide(g, port, counts, win, need, un)
		switch {
		case res.peak > 0:
			hits = append(hits, hit{g, n, res, true})
		case proto == engine.ProtoTCP && n >= slowNeed && float64(in.unansweredOf(g)) >= slowUn*float64(len(g)):
			hits = append(hits, hit{g, n, res, false})
		}
	})
	med := median(perPair)
	for _, h := range hits {
		conv := engine.Selection{Conversations: []engine.ConversationID{in.flows[h.g[0]].Conv}}
		if !h.isRun {
			first, last := in.times[h.g[0]].first, in.times[h.g[len(h.g)-1]].first
			r.add(finding{kind: "scan.slow", grade: gradeBy(float64(h.n), float64(slowNeed)), subject: conv, members: h.g,
				spans: []engine.Window{span(first, last)}, weight: int64(h.n),
				nums: []num{{nTotalPorts, int64(h.n)}, {nDuration, int64(last - first)}, {nUnanswered, ppm(in.unansweredOf(h.g), int64(len(h.g)))}, {nMedian, med}}})
			continue
		}
		r.add(finding{kind: kind, grade: gradeBy(float64(h.res.peak), float64(need)), subject: conv, members: h.res.members,
			spans: h.res.hits, weight: int64(h.res.peak),
			nums: []num{{nPorts, int64(h.res.peak)}, {nWindow, int64(h.res.peakWin.End - h.res.peakWin.Start)}, {nTotalPorts, int64(h.n)},
				{nUnanswered, ppm(in.unansweredOf(h.res.members), int64(len(h.res.members)))}, {nMedian, med}}})
	}
}

// horizontal finds host sweeps (scan.sweep) and their slow form: one source reaching many hosts
// on one TCP or UDP port. One finding per source, over all the ports it swept.
func (r *run) horizontal() {
	in, s := r.in, r.s
	need, win, un := int(s.get("scan.sweep", "hosts")), secs(s.get("scan.sweep", "seconds")), s.get("scan.sweep", "unanswered")/100
	slowNeed, slowUn := int(s.get("scan.slow", "hosts")), s.get("scan.slow", "unanswered")/100
	ids := in.flowsWhere(func(f engine.Flow) bool { return f.Proto == engine.ProtoTCP || f.Proto == engine.ProtoUDP })
	counts, stamp := make([]int32, len(in.endpoints)), make([]uint32, len(in.endpoints))
	var gen uint32
	host := func(f engine.FlowID) int { return int(in.flows[f].B) }

	type agg struct {
		src                  engine.EndpointID
		members              []engine.FlowID
		spans                []engine.Window
		peak, ports, hosts   int
		peakPort             uint16
		peakWin              engine.Window
		slowMembers          []engine.FlowID
		slowPorts, slowHosts int
		slowFirst, slowLast  time.Duration
		haveSweep, haveSlow  bool
	}
	var cur agg
	flush := func() {
		src := engine.Selection{Endpoints: []engine.EndpointID{cur.src}}
		if cur.haveSweep {
			r.add(finding{kind: "scan.sweep", grade: gradeBy(float64(cur.peak), float64(need)), subject: src, members: cur.members,
				spans: cur.spans, weight: int64(cur.peak),
				nums: []num{{nHosts, int64(cur.peak)}, {nWindow, int64(cur.peakWin.End - cur.peakWin.Start)}, {nPort, int64(cur.peakPort)},
					{nPorts, int64(cur.ports)}, {nTotalHosts, int64(cur.hosts)}, {nUnanswered, ppm(in.unansweredOf(cur.members), int64(len(cur.members)))}}})
		}
		if cur.haveSlow {
			r.add(finding{kind: "scan.slow", grade: gradeBy(float64(cur.slowHosts), float64(slowNeed)), subject: src, members: cur.slowMembers,
				spans: []engine.Window{span(cur.slowFirst, cur.slowLast)}, weight: int64(cur.slowHosts),
				nums: []num{{nTotalHosts, int64(cur.slowHosts)}, {nPorts, int64(cur.slowPorts)}, {nDuration, int64(cur.slowLast - cur.slowFirst)},
					{nUnanswered, ppm(in.unansweredOf(cur.slowMembers), int64(len(cur.slowMembers)))}}})
		}
	}
	started := false
	groups(in, ids, func(f engine.FlowID) uint64 {
		fl := &in.flows[f]
		return uint64(fl.A)<<32 | uint64(fl.Proto)<<16 | uint64(fl.BPort)
	}, func(g []engine.FlowID) {
		src := in.flows[g[0]].A
		if !started || src != cur.src {
			if started {
				flush()
			}
			cur, started = agg{src: src}, true
		}
		gen++
		n := distinct(g, host, stamp, gen)
		if n < min(need, slowNeed) {
			return
		}
		first, last := in.times[g[0]].first, in.times[g[len(g)-1]].first
		if res := in.slide(g, host, counts, win, need, un); res.peak > 0 {
			cur.haveSweep = true
			cur.members = append(cur.members, res.members...)
			cur.spans = append(cur.spans, res.hits...)
			cur.ports++
			cur.hosts = max(cur.hosts, n)
			if res.peak > cur.peak {
				cur.peak, cur.peakPort, cur.peakWin = res.peak, in.flows[g[0]].BPort, res.peakWin
			}
			return
		}
		if n >= slowNeed && float64(in.unansweredOf(g)) >= slowUn*float64(len(g)) {
			if !cur.haveSlow {
				cur.slowFirst, cur.slowLast = first, last
			}
			cur.haveSlow = true
			cur.slowMembers = append(cur.slowMembers, g...)
			cur.slowPorts++
			cur.slowHosts = max(cur.slowHosts, n)
			cur.slowFirst, cur.slowLast = min(cur.slowFirst, first), max(cur.slowLast, last)
		}
	})
	if started {
		flush()
	}
}
