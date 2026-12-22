package detect

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// run is one detection pass: the input, the settings in effect and the findings so far.
type run struct {
	ctx     context.Context
	in      *input
	s       *settings
	out     []finding
	perKind map[string]int     // findings of each kind in out
	dropped map[string]int     // findings of each kind dropped while running, to keep out bounded
	floor   map[string]finding // per compacted kind, the lightest it kept: anything lighter can't be kept
	scanErr error              // why the record scan failed, if it did (not a stop)
}

// pending is how many findings of one kind out may hold before the lightest are dropped: well
// above what finish keeps, so findings that merge by identity are rarely split, and bounded so a
// crafted capture can't grow out to one finding per flow (D25).
const pending = 4 * maxPerKind

func (r *run) add(f finding) {
	if !r.s.on(f.kind) {
		return
	}
	if fl, ok := r.floor[f.kind]; ok && rank(f, fl) > 0 {
		r.dropped[f.kind]++
		return
	}
	if !f.ordered && !increasing(f.members) {
		f.members = sortedIDs(f.members)
	}
	var more int
	f.spans, more = mergeSpans(f.spans)
	if more > 0 {
		f.nums = append(f.nums, num{nSpansMore, int64(more)})
	}
	r.out = append(r.out, f)
	if r.perKind == nil {
		r.perKind, r.dropped, r.floor = map[string]int{}, map[string]int{}, map[string]finding{}
	}
	if r.perKind[f.kind]++; r.perKind[f.kind] > pending {
		r.compact(f.kind)
	}
}

// drop counts n findings of kind left out before they reached add, which takes none of a kind
// switched off.
func (r *run) drop(kind string, n int) {
	if n <= 0 || !r.s.on(kind) {
		return
	}
	if r.dropped == nil {
		r.perKind, r.dropped, r.floor = map[string]int{}, map[string]int{}, map[string]finding{}
	}
	r.dropped[kind] += n
}

// heaviest keeps of each kind in fs the maxPerKind findings finish would keep and counts the rest
// as dropped, so a list built before add stays bounded too.
func (r *run) heaviest(fs []finding) []finding {
	slices.SortStableFunc(fs, func(a, b finding) int { return cmp.Or(cmp.Compare(byName[a.kind], byName[b.kind]), rank(a, b)) })
	out := fs[:0]
	for i := 0; i < len(fs); {
		j := i
		for j < len(fs) && fs[j].kind == fs[i].kind {
			j++
		}
		n := min(j-i, maxPerKind)
		out = append(out, fs[i:i+n]...)
		r.drop(fs[i].kind, j-i-n)
		i = j
	}
	return out
}

// compact merges the findings of kind in out that share an identity, as finish would, so one
// subject's many can't push the others out (#72), then keeps the heaviest maxPerKind and counts the
// rest as dropped.
func (r *run) compact(kind string) {
	var of []finding
	rest := r.out[:0]
	for _, f := range r.out {
		if f.kind == kind {
			of = append(of, f)
		} else {
			rest = append(rest, f)
		}
	}
	of = merge(of)
	if len(of) > maxPerKind {
		slices.SortStableFunc(of, rank)
		r.dropped[kind] += len(of) - maxPerKind
		of = of[:maxPerKind]
		r.floor[kind] = of[maxPerKind-1]
	}
	r.out = append(rest, of...)
	r.perKind[kind] = len(of)
}

func secs(v float64) time.Duration { return time.Duration(v * float64(time.Second)) }

// vertical finds port scans (scan.port for TCP, scan.udp for UDP) and their slow form: one
// source reaching many ports on one host. A refused probe counts as unanswered.
func (r *run) vertical(kind string, proto engine.Proto) {
	in, s := r.in, r.s
	need, win, un := int(s.get(kind, "ports")), secs(s.get(kind, "seconds")), s.get(kind, "unanswered")/100
	slowNeed, slowUn := int(s.get("scan.slow", "ports")), s.get("scan.slow", "unanswered")/100
	ids := in.flowsWhere(func(f engine.Flow) bool { return f.Proto == proto })
	counts, stamp := make([]int32, 1<<16), make([]uint32, 1<<16)
	var gen uint32
	port := func(f engine.FlowID) int { return int(in.port(f)) }

	type hit struct {
		g     []engine.FlowID
		n     int
		res   slideResult
		isRun bool // reached the count within the window; else a slow scan
	}
	var perPair []int64
	var hits []hit
	groups(in, ids, func(f engine.FlowID) uint64 { return uint64(in.src(f))<<32 | uint64(in.dst(f)) }, func(g []engine.FlowID) {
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
			first, last := in.times[h.g[0]].First, in.times[h.g[len(h.g)-1]].First
			r.add(finding{kind: "scan.slow", grade: gradeBy(float64(h.n), float64(slowNeed)), subject: conv, members: h.g,
				spans: []engine.Window{span(first, last)}, weight: int64(h.n),
				nums: []num{{nTotalPorts, int64(h.n)}, {nDuration, int64(last - first)}, {nUnanswered, ppm(in.unansweredOf(h.g), int64(len(h.g)))}, {nMedian, med}, in.from(h.g[0])}})
			continue
		}
		r.add(finding{kind: kind, grade: gradeBy(float64(h.res.peak), float64(need)), subject: conv, members: h.res.members,
			spans: h.res.hits, weight: int64(h.res.peak),
			nums: []num{{nPorts, int64(h.res.peak)}, {nWindow, int64(h.res.peakWin.End - h.res.peakWin.Start)}, {nTotalPorts, int64(h.n)},
				{nUnanswered, ppm(in.unansweredOf(h.res.members), int64(len(h.res.members)))}, {nMedian, med}, in.from(h.g[0])}})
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
	host := func(f engine.FlowID) int { return int(in.dst(f)) }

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
		src, _, port := in.ends(f)
		return uint64(src)<<32 | uint64(in.flows[f].Proto)<<16 | uint64(port)
	}, func(g []engine.FlowID) {
		src := in.src(g[0])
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
		first, last := in.times[g[0]].First, in.times[g[len(g)-1]].First
		if res := in.slide(g, host, counts, win, need, un); res.peak > 0 {
			cur.haveSweep = true
			cur.members = append(cur.members, res.members...)
			cur.spans = append(cur.spans, res.hits...)
			cur.ports++
			cur.hosts = max(cur.hosts, n)
			if res.peak > cur.peak {
				cur.peak, cur.peakPort, cur.peakWin = res.peak, in.port(g[0]), res.peakWin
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
