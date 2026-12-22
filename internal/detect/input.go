package detect

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// input is what the flow-table detectors read: a capture's tables once indexing has ended. The
// per-flow slices are the engine's, shared: never written.
type input struct {
	span      engine.Window
	stats     engine.Stats
	endpoints []engine.Endpoint
	convs     []engine.Conversation
	flows     []engine.Flow
	totals    [][2]engine.Bucket                                                           // per flow: [0] sent by its A (which sent its first packet), [1] by its B
	times     []engine.FlowTime                                                            // per flow: its first and last packet, both directions (D124)
	facts     []engine.FlowFacts                                                           // per flow, by direction as totals
	scan      func(ctx context.Context, fn func([]engine.Packet) bool) error               // every packet in time order, in batches, until fn returns false
	macs      *engine.MACTable                                                             // what ARP and neighbour discovery said; nil for none
	match     func(ctx context.Context, fs []*engine.Filter) ([]engine.FlowDirBits, error) // the watch rules' matches, per flow and direction
}

// load reads c's tables. Call it after c.Wait. It reports false if c was closed meanwhile: the
// per-flow tables are then gone.
func load(c *engine.Capture) (*input, bool) {
	in := &input{span: c.Span(), stats: c.Stats(), endpoints: c.Endpoints(), convs: c.Conversations(), flows: c.Flows()}
	in.totals, in.times = c.FlowTotals()
	in.facts = c.FlowFacts()
	in.macs = c.MACs()
	if n := len(in.flows); len(in.totals) != n || len(in.times) != n || len(in.facts) != n {
		return nil, false
	}
	in.scan = func(ctx context.Context, fn func([]engine.Packet) bool) error { return c.ScanPackets(ctx, in.span, fn) }
	in.match = c.MatchFlows
	return in, true
}

// opener is the side of f that opened it, 0 (its A) or 1. For TCP: the side that alone sent a SYN
// without ACK; with no SYN seen (the connection was open before the capture began, or the capture
// saw one direction only), the side facing one that sent a SYN-ACK and went on after it (D293: bare
// SYN-ACKs are how a probe looks); then, with data both ways, the side whose port is not a well-known one (under 1024) when exactly one is. Otherwise
// its A, which sent its first packet (D31): a capture that starts mid-connection often shows the
// server first. Probes without data keep D31, so a scanner's source port can't turn it round.
func (in *input) opener(f engine.FlowID) int { return opener(&in.flows[f], &in.facts[f]) }

func opener(fl *engine.Flow, ff *engine.FlowFacts) int {
	if fl.Proto != engine.ProtoTCP {
		return 0
	}
	a, b := ff.Dir[0].Seen, ff.Dir[1].Seen
	switch {
	case a&engine.SeenSYN != 0:
		return 0
	case b&engine.SeenSYN != 0:
		return 1
	case accepted(a):
		return 1
	case accepted(b):
		return 0
	case a&b&engine.SeenData != 0 && fl.APort < 1024 && fl.BPort >= 1024:
		return 1
	}
	return 0
}

// accepted reports whether a side that sent these Seen bits accepted a connection: a SYN-ACK, then
// an ACK, data or FIN.
func accepted(seen uint16) bool {
	return seen&engine.SeenSYNACK != 0 && seen&(engine.SeenACKOnly|engine.SeenData|engine.SeenFIN) != 0
}

// ends gives f's opener, the endpoint it reached and the port reached there.
func (in *input) ends(f engine.FlowID) (src, dst engine.EndpointID, port uint16) {
	return ends(&in.flows[f], in.opener(f))
}

func ends(fl *engine.Flow, opener int) (src, dst engine.EndpointID, port uint16) {
	if opener == 1 {
		return fl.B, fl.A, fl.APort
	}
	return fl.A, fl.B, fl.BPort
}

func (in *input) src(f engine.FlowID) engine.EndpointID { s, _, _ := in.ends(f); return s }
func (in *input) dst(f engine.FlowID) engine.EndpointID { _, d, _ := in.ends(f); return d }
func (in *input) port(f engine.FlowID) uint16           { _, _, p := in.ends(f); return p }

// back is what the side f reached sent.
func (in *input) back(f engine.FlowID) engine.Bucket { return in.totals[f][1-in.opener(f)] }

// refused reports whether f is TCP and the side reached answered with RST alone: no SYN-ACK and
// no data (a closed port). The Seen bits mean other things for other protocols.
func (in *input) refused(f engine.FlowID) bool {
	if in.flows[f].Proto != engine.ProtoTCP {
		return false
	}
	b := in.facts[f].Dir[1-in.opener(f)].Seen
	return b&engine.SeenRST != 0 && b&(engine.SeenSYNACK|engine.SeenData) == 0
}

// fragments reports whether f is a TCP or UDP flow of later fragments: no ports, as the engine
// gives packets without a transport header (D181).
func (in *input) fragments(f engine.FlowID) bool {
	fl := &in.flows[f]
	d := &in.facts[f].Dir
	return (fl.Proto == engine.ProtoTCP || fl.Proto == engine.ProtoUDP) && fl.APort == 0 && fl.BPort == 0 &&
		(d[0].Seen|d[1].Seen)&engine.SeenLaterFragment != 0
}

// answered reports whether the side f reached sent anything back other than a refusal.
func (in *input) answered(f engine.FlowID) bool { return in.back(f).Packets > 0 && !in.refused(f) }

func (in *input) packets(f engine.FlowID) int64 {
	return in.totals[f][0].Packets + in.totals[f][1].Packets
}

func (in *input) bytes(f engine.FlowID) int64 { return in.totals[f][0].Bytes + in.totals[f][1].Bytes }

// flowsWhere returns the IDs of the flows keep accepts, in ID order.
// Flows of later fragments only are never connections, so they are left out.
func (in *input) flowsWhere(keep func(engine.Flow) bool) []engine.FlowID {
	var ids []engine.FlowID
	for i := range in.flows {
		if keep(in.flows[i]) && !in.fragments(engine.FlowID(i)) {
			ids = append(ids, engine.FlowID(i))
		}
	}
	return ids
}

// groups sorts ids by key, then first seen, then ID, and calls fn for each run of equal keys.
// Keys are worked out once each, not per comparison: at the flow cap the sort is most of a
// detector's time (M3-S3).
func groups(in *input, ids []engine.FlowID, key func(engine.FlowID) uint64, fn func([]engine.FlowID)) {
	type keyed struct {
		key   uint64
		first time.Duration
		id    engine.FlowID
	}
	ks := make([]keyed, len(ids))
	for i, f := range ids {
		ks[i] = keyed{key(f), in.times[f].First, f}
	}
	slices.SortFunc(ks, func(a, b keyed) int {
		if a.key != b.key {
			return cmp.Compare(a.key, b.key)
		}
		if a.first != b.first {
			return cmp.Compare(a.first, b.first)
		}
		return cmp.Compare(a.id, b.id)
	})
	for i, k := range ks {
		ids[i] = k.id
	}
	for i := 0; i < len(ks); {
		j := i + 1
		for j < len(ks) && ks[j].key == ks[i].key {
			j++
		}
		fn(ids[i:j])
		i = j
	}
}

// distinct counts the distinct keys of ids, using stamp (one entry per possible key, each zero
// or older than gen) so it needs no clearing between calls.
func distinct(ids []engine.FlowID, key func(engine.FlowID) int, stamp []uint32, gen uint32) int {
	n := 0
	for _, f := range ids {
		if k := key(f); stamp[k] != gen {
			stamp[k] = gen
			n++
		}
	}
	return n
}

// slideResult is where a run of flows reached a count of distinct keys within a time window.
type slideResult struct {
	hits    []engine.Window // merged windows that reached the count
	members []engine.FlowID // the flows inside them, in the run's order
	peak    int             // the most distinct keys in one such window
	peakWin engine.Window
}

// slide walks ids (sorted by first seen) with a window of length win and reports where the
// window held at least need distinct keys with at least unanswered (a fraction) of its flows
// unanswered. counts has one entry per possible key, all zero; slide leaves them zero.
func (in *input) slide(ids []engine.FlowID, key func(engine.FlowID) int, counts []int32, win time.Duration, need int, unanswered float64) (r slideResult) {
	l, nDistinct, nUnanswered, added := 0, 0, 0, 0
	drop := func(f engine.FlowID) {
		k := key(f)
		if counts[k]--; counts[k] == 0 {
			nDistinct--
		}
		if !in.answered(f) {
			nUnanswered--
		}
	}
	for i, f := range ids {
		k := key(f)
		if counts[k] == 0 {
			nDistinct++
		}
		counts[k]++
		if !in.answered(f) {
			nUnanswered++
		}
		for in.times[f].First-in.times[ids[l]].First > win {
			drop(ids[l])
			l++
		}
		if nDistinct < need || float64(nUnanswered) < unanswered*float64(i-l+1) {
			continue
		}
		w := span(in.times[ids[l]].First, in.times[f].First)
		if n := len(r.hits); n > 0 && w.Start <= r.hits[n-1].End {
			r.hits[n-1].End = max(r.hits[n-1].End, w.End)
		} else {
			r.hits = append(r.hits, w)
		}
		r.members = append(r.members, ids[max(l, added):i+1]...)
		added = i + 1
		if nDistinct > r.peak {
			r.peak, r.peakWin = nDistinct, w
		}
	}
	for ; l < len(ids); l++ {
		drop(ids[l])
	}
	return r
}

func (in *input) unansweredOf(ids []engine.FlowID) int64 {
	var n int64
	for _, f := range ids {
		if !in.answered(f) {
			n++
		}
	}
	return n
}

// median of xs, which it sorts; 0 for none.
func median(xs []int64) int64 {
	if len(xs) == 0 {
		return 0
	}
	slices.Sort(xs)
	return xs[len(xs)/2]
}

// sortedIDs is ids sorted and without repeats, in a new slice.
// increasing reports whether ids are sorted and distinct already, so a list several findings
// share needn't be copied for each.
func increasing[T cmp.Ordered](ids []T) bool {
	for i := 1; i < len(ids); i++ {
		if ids[i] <= ids[i-1] {
			return false
		}
	}
	return true
}

func sortedIDs[T cmp.Ordered](ids []T) []T {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	return slices.Compact(ids)
}
