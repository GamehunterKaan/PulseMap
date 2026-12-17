package detect

import (
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// ICMP messages and fragments, counted per packet in the shared record scan (D196's header byte):
// icmp-msg.burst, .unreachable, .time-exceeded and .redirect, and header.fragments.

// winCounter finds, per endpoint, the most events within a window of length w. It counts in
// slices of w/2 and sums the last three, so it sees every burst of w and may join one up to 1.5 w
// long: no per-event state, a fixed 24 bytes an endpoint, made on first use.
type winCounter struct {
	start, half time.Duration
	n           int
	st          []winState
}

type winState struct{ last, cur, p1, p2, peak, peakAt int32 }

func newWinCounter(start, w time.Duration, n int) *winCounter {
	return &winCounter{start: start, half: max(w/2, time.Millisecond), n: n}
}

func (c *winCounter) add(id engine.EndpointID, at time.Duration) {
	if c.st == nil {
		c.st = make([]winState, c.n)
	}
	k := int32((at - c.start) / c.half)
	s := &c.st[id]
	switch k - s.last {
	case 0:
		s.cur++
	case 1:
		s.p2, s.p1, s.cur = s.p1, s.cur, 1
	case 2:
		s.p2, s.p1, s.cur = s.cur, 0, 1
	default:
		s.p2, s.p1, s.cur = 0, 0, 1
	}
	s.last = k
	if sum := s.cur + s.p1 + s.p2; sum > s.peak {
		s.peak, s.peakAt = sum, k
	}
}

// window is the three slices ending at slice k.
func (c *winCounter) window(k int32) engine.Window {
	return engine.Window{Start: c.start + time.Duration(k-2)*c.half, End: c.start + time.Duration(k+1)*c.half}
}

// messages holds the record scan's per-packet ICMP and fragment counts.
type messages struct {
	burst, unreachFrom, unreachTo, exceededFrom, exceededTo *winCounter
	redirects, frags, fragBytes                             []int64 // per endpoint, made on first use
	n                                                       int
}

func newMessages(r *run) *messages {
	in, s := r.in, r.s
	n := len(in.endpoints)
	w := func(kind string) time.Duration { return secs(s.get(kind, "seconds")) }
	return &messages{
		burst:        newWinCounter(in.span.Start, w("icmp-msg.burst"), n),
		unreachFrom:  newWinCounter(in.span.Start, w("icmp-msg.unreachable"), n),
		unreachTo:    newWinCounter(in.span.Start, w("icmp-msg.unreachable"), n),
		exceededFrom: newWinCounter(in.span.Start, w("icmp-msg.time-exceeded"), n),
		exceededTo:   newWinCounter(in.span.Start, w("icmp-msg.time-exceeded"), n),
		n:            n,
	}
}

func (m *messages) count(xs *[]int64, id engine.EndpointID, v int64) {
	if *xs == nil {
		*xs = make([]int64, m.n)
	}
	(*xs)[id] += v
}

// add counts one packet from src to dst. A packet without its header byte is a later fragment
// when it is TCP or ICMP; a UDP one is when its flow has no ports, as later fragments' flows have.
func (m *messages) add(in *input, p *engine.Packet, src, dst engine.EndpointID) {
	switch p.Proto {
	case engine.ProtoTCP:
		if !p.Header {
			m.fragment(src, p)
		}
		return
	case engine.ProtoUDP:
		if fl := &in.flows[p.Flow]; fl.APort == 0 && fl.BPort == 0 {
			m.fragment(src, p)
		}
		return
	case engine.ProtoICMP:
	default:
		return
	}
	if !p.Header {
		m.fragment(src, p)
		return
	}
	m.burst.add(src, p.Offset)
	v4 := in.endpoints[src].Addr.Unmap().Is4()
	switch t := p.ICMPType; {
	case v4 && t == 3, !v4 && t == 1:
		m.unreachFrom.add(src, p.Offset)
		m.unreachTo.add(dst, p.Offset)
	case v4 && t == 11, !v4 && t == 3:
		m.exceededFrom.add(src, p.Offset)
		m.exceededTo.add(dst, p.Offset)
	case v4 && t == 5, !v4 && t == 137:
		m.count(&m.redirects, src, 1)
	}
}

func (m *messages) fragment(src engine.EndpointID, p *engine.Packet) {
	m.count(&m.frags, src, 1)
	m.count(&m.fragBytes, src, int64(p.Size))
}

// sent is one endpoint's flagged finding and which way it is the subject: as sender or receiver.
type sent struct {
	f    *finding
	from bool
}

// findings turns the counts into findings, each with the ICMP flows (or fragments' flows) of its
// endpoint that carried such messages that way.
func (m *messages) findings(r *run) {
	in, s := r.in, r.s
	var out []*finding
	flagged := map[engine.EndpointID][]sent{} // keyed by the flagged endpoints only
	flag := func(id engine.EndpointID, f finding, from bool) {
		out = append(out, &f)
		flagged[id] = append(flagged[id], sent{&f, from})
	}
	windowed := func(kind string, c *winCounter, need float64, from bool) {
		if c.st == nil {
			return
		}
		for id, st := range c.st {
			if float64(st.peak) < need {
				continue
			}
			w := c.window(st.peakAt)
			w.Start = max(w.Start, in.span.Start)
			side := int64(1)
			if from {
				side = 0
			}
			flag(engine.EndpointID(id), finding{kind: kind, grade: gradeBy(float64(st.peak), need), subject: endpointSel(id),
				spans: []engine.Window{w}, weight: int64(st.peak),
				nums: []num{{nCount, int64(st.peak)}, {nWindow, int64(w.End - w.Start)}, {nSide, side}}}, from)
		}
	}
	windowed("icmp-msg.burst", m.burst, s.get("icmp-msg.burst", "rate")*s.get("icmp-msg.burst", "seconds"), true)
	windowed("icmp-msg.unreachable", m.unreachFrom, s.get("icmp-msg.unreachable", "messages"), true)
	windowed("icmp-msg.unreachable", m.unreachTo, s.get("icmp-msg.unreachable", "messages"), false)
	windowed("icmp-msg.time-exceeded", m.exceededFrom, s.get("icmp-msg.time-exceeded", "messages"), true)
	windowed("icmp-msg.time-exceeded", m.exceededTo, s.get("icmp-msg.time-exceeded", "messages"), false)
	if need := s.get("icmp-msg.redirect", "messages"); m.redirects != nil {
		for id, n := range m.redirects {
			if float64(n) >= need {
				flag(engine.EndpointID(id), finding{kind: "icmp-msg.redirect", grade: gradeBy(float64(n), need), subject: endpointSel(id),
					spans: []engine.Window{in.span}, weight: n, nums: []num{{nCount, n}, {nSide, 0}}}, true)
			}
		}
	}
	if need, small := s.get("header.fragments", "fragments"), s.get("header.fragments", "size"); m.frags != nil {
		for id, n := range m.frags {
			if float64(n) >= need && float64(m.fragBytes[id]) < small*float64(n) {
				flag(engine.EndpointID(id), finding{kind: "header.fragments", grade: gradeBy(float64(n), need), subject: endpointSel(id),
					spans: []engine.Window{in.span}, weight: n, nums: []num{{nCount, n}, {nBytes, m.fragBytes[id] / n}}}, true)
			}
		}
	}
	if len(out) == 0 {
		return
	}
	// One pass over the flows: each flagged finding takes its endpoint's flows that sent (or
	// received) such packets in its window, from the per-flow facts.
	for i := range in.flows {
		fl := &in.flows[i]
		for d := range 2 {
			seen := in.facts[i].Dir[d].Seen
			if in.totals[i][d].Packets == 0 {
				continue
			}
			from, to := fl.A, fl.B
			if d == 1 {
				from, to = to, from
			}
			for _, e := range []struct {
				id     engine.EndpointID
				asFrom bool
			}{{from, true}, {to, false}} {
				for _, x := range flagged[e.id] {
					if x.from == e.asFrom && carries(x.f.kind, fl.Proto, seen) && overlaps(in.times[i], x.f.spans[0]) {
						x.f.members = append(x.f.members, engine.FlowID(i))
					}
				}
			}
		}
	}
	for _, f := range out {
		if f.kind != "icmp-msg.burst" && f.kind != "header.fragments" && f.kind != "icmp-msg.redirect" {
			f.nums = append(f.nums, num{nPeers, int64(peersOf(in, f))})
		}
		r.add(*f)
	}
}

// carries reports whether a way of a flow with these Seen bits sent packets of kind's sort.
func carries(kind string, p engine.Proto, seen uint16) bool {
	if kind == "header.fragments" {
		return seen&engine.SeenLaterFragment != 0
	}
	if p != engine.ProtoICMP {
		return false
	}
	switch kind {
	case "icmp-msg.unreachable":
		return seen&(engine.SeenUnreachable|engine.SeenPortUnreachable) != 0
	case "icmp-msg.time-exceeded":
		return seen&engine.SeenTimeExceeded != 0
	case "icmp-msg.redirect":
		return seen&engine.SeenRedirect != 0
	}
	return seen&^fragBits != 0
}

func overlaps(t engine.FlowTime, w engine.Window) bool { return t.First < w.End && t.Last >= w.Start }

// peersOf is how many distinct endpoints were on the other side of f's flows.
func peersOf(in *input, f *finding) int {
	subj := f.subject.Endpoints[0]
	var peers []engine.EndpointID
	for _, id := range f.members {
		fl := &in.flows[id]
		if fl.A == subj {
			peers = append(peers, fl.B)
		} else {
			peers = append(peers, fl.A)
		}
	}
	return len(sortedIDs(peers))
}

func endpointSel(id int) engine.Selection {
	return engine.Selection{Endpoints: []engine.EndpointID{engine.EndpointID(id)}}
}
