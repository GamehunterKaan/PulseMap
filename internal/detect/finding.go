package detect

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// grade is a finding's strength (D148(1)).
type grade uint8

const (
	low grade = iota + 1
	medium
	high
)

// gradeBy grades a value against the threshold it passed: four times it is high, twice it is
// medium, anything less is low.
func gradeBy(v, threshold float64) grade {
	switch {
	case v >= 4*threshold:
		return high
	case v >= 2*threshold:
		return medium
	}
	return low
}

// nkey names one number of a finding's evidence. The cache stores them, so a key's meaning and
// unit never change without a new Version.
type nkey uint16

const (
	_           nkey = iota
	nPorts           // distinct ports
	nHosts           // distinct hosts
	nPeers           // distinct peers
	nFlows           // flows
	nPackets         // packets
	nBytes           // bytes
	nBytesBack       // bytes in the other direction
	nWindow          // the time a count was reached in, ns
	nDuration        // ns
	nUnanswered      // share, parts per million
	nShare           // share, parts per million
	nMedian          // the capture's median of the same count
	nRatio           // a ratio, thousandths
	nInterval        // ns
	nJitter          // share of the interval, parts per million
	nPeak            // packets in the busiest bucket
	nTypical         // packets in a usual bucket, thousandths
	nBucket          // bucket width, ns
	nPort            // a port number
	nProto           // an IP protocol number
	nSources         // distinct sources
	nSpansMore       // spans left out past maxSpans
	nFallback        // 1: a fixed threshold was used, the sample being too small for a relative one
	nTotalPorts      // distinct ports over the whole capture
	nTotalHosts      // distinct hosts over the whole capture
	nReason          // why an address is odd: oddSelf, oddLoopback, …
	nOneWay          // 1: graded a step down because the capture saw one direction only (T3)
	nCount           // how many (gaps, …)
	nSide            // which way: 0 sent by the flow's A, 1 by its B
	nMin             // the least of a range (TTL)
	nMax             // the most of a range (TTL)
	nRSTMin          // the least TTL of the RSTs that way
	nRSTMax          // the most TTL of the RSTs that way
	nMoreMACs        // messages for an address's MACs past the four the MAC table keeps
	nBindings        // which of an entry's bindings a MAC finding is about: bit i for binding i
	nOwnHost         // share of the capture's conversations the endpoint is in, ppm, when it is the capture's own host
	nFrom            // which end of the finding's conversation opened its flows: 0 its A, 1 its B
	nJoined          // how many findings of one identity this one was joined from; the other numbers are the heaviest's
)

type num struct {
	key nkey
	v   int64
}

func ppm(part, whole int64) int64 {
	if whole <= 0 {
		return 0
	}
	return int64(float64(part) / float64(whole) * 1e6) // in float: hours in nanoseconds times a million overflow int64
}

// finding is one finding as a detector builds it, before the engine's bounds are applied.
type finding struct {
	kind    string
	grade   grade
	subject engine.Selection // one kind set (D89(1))
	proto   engine.Proto     // spike.protocol only
	rule    uint16           // watch only: the rule's index in Config.Watch
	members []engine.FlowID  // every flow it is made of, sorted, uncut (may be shared: never modified)
	ordered bool             // members is known to be sorted and distinct: a list thousands may share, not checked for each
	more    int              // flows it is made of left out of members already
	spans   []engine.Window
	nums    []num
	joined  int   // findings of the same identity joined into this one
	weight  int64 // ranks findings of one kind and grade: the busiest first

	frames                 []uint64 // a MAC finding's frames, sorted, at most maxRows
	macEntries, macSenders []uint32 // a MAC finding's rows of the MAC table, sorted, at most maxRows each
}

// Bounds of the findings list (D25, M3-contract §3).
const (
	maxPerKind  = 1000
	maxFindings = 10000
	maxSpans    = 16
	maxNums     = 16
	maxIDs      = 4096 // per finding: subject IDs, and flows kept in Flows
	maxRows     = 16   // per finding: frames, MAC entries and MAC senders
)

// mergeSpans sorts and merges ws; past maxSpans it keeps the longest and says how many it left.
func mergeSpans(ws []engine.Window) (out []engine.Window, more int) {
	ws = slices.Clone(ws)
	slices.SortFunc(ws, func(a, b engine.Window) int { return cmp.Compare(a.Start, b.Start) })
	for _, w := range ws {
		if n := len(out); n > 0 && w.Start <= out[n-1].End {
			out[n-1].End = max(out[n-1].End, w.End)
			continue
		}
		out = append(out, w)
	}
	if len(out) <= maxSpans {
		return out, 0
	}
	more = len(out) - maxSpans
	slices.SortStableFunc(out, func(a, b engine.Window) int {
		return cmp.Compare(b.End-b.Start, a.End-a.Start)
	})
	out = out[:maxSpans]
	slices.SortFunc(out, func(a, b engine.Window) int { return cmp.Compare(a.Start, b.Start) })
	return out, more
}

// span is the window from first to last, at least 1 ns long so it is never empty, and never past
// the last time there is.
func span(first, last time.Duration) engine.Window {
	const limit = math.MaxInt64 - 1
	return engine.Window{Start: min(first, limit), End: min(max(last, first), limit) + 1}
}

// subjectKey orders findings of one kind deterministically.
func subjectKey(s engine.Selection) uint32 {
	switch {
	case len(s.Endpoints) > 0:
		return uint32(s.Endpoints[0])
	case len(s.Conversations) > 0:
		return uint32(s.Conversations[0])
	case len(s.Flows) > 0:
		return uint32(s.Flows[0])
	}
	return 0
}

// finish applies the per-kind and total caps and puts the list in its order: by the detectors'
// order, then grade, weight and subject. omitted counts what each kind lost to the caps.
// rank orders findings heaviest first: grade, then weight, then subject, protocol and MAC rows.
func rank(a, b finding) int {
	return cmp.Or(
		cmp.Compare(b.grade, a.grade),
		cmp.Compare(b.weight, a.weight),
		cmp.Compare(subjectKey(a.subject), subjectKey(b.subject)),
		cmp.Compare(a.proto, b.proto),
		cmp.Compare(a.rule, b.rule),
		slices.Compare(a.macEntries, b.macEntries),
		slices.Compare(a.macSenders, b.macSenders),
	)
}

func finish(fs []finding) (kept []finding, omitted map[string]int) {
	fs = merge(fs)
	for i := range fs {
		if n := fs[i].joined; n > 0 {
			fs[i].nums = append(slices.Clone(fs[i].nums), num{nJoined, int64(n) + 1})
		}
	}
	omitted = map[string]int{}
	order := func(a, b finding) int {
		return cmp.Or(cmp.Compare(byName[a.kind], byName[b.kind]), rank(a, b))
	}
	slices.SortStableFunc(fs, order)
	for i := 0; i < len(fs); {
		j := i
		for j < len(fs) && fs[j].kind == fs[i].kind {
			j++
		}
		n := min(j-i, maxPerKind)
		kept = append(kept, fs[i:i+n]...)
		if j-i > n {
			omitted[fs[i].kind] += j - i - n
		}
		i = j
	}
	if len(kept) > maxFindings {
		slices.SortStableFunc(kept, rank)
		for _, f := range kept[maxFindings:] {
			omitted[f.kind]++
		}
		kept = kept[:maxFindings]
		slices.SortStableFunc(kept, order)
	}
	return kept, omitted
}

// identity is what makes a finding itself across reruns (M3-contract §11 C2): kind, subject and
// protocol, MAC rows and watch rule.
func identity(f *finding) string {
	return fmt.Sprint(f.kind, "|", f.proto, "|", f.rule, "|", f.subject.Endpoints, f.subject.Conversations, f.subject.Flows, "|", f.macEntries, f.macSenders)
}

// merge joins findings with one identity, which the engine refuses twice (a pair scanning each
// other both ways; beacons to two ports of one conversation): the flows and spans of both, the
// higher grade, and the numbers of the heavier.
func merge(fs []finding) []finding {
	at := make(map[string]int, len(fs))
	added := map[int][]engine.FlowID{} // the flows joining out[i], sorted in once at the end
	out := fs[:0]
	for _, f := range fs {
		id := identity(&f)
		i, dup := at[id]
		if !dup {
			at[id] = len(out)
			out = append(out, f)
			continue
		}
		g := &out[i]
		if f.weight > g.weight {
			g.nums, g.weight = f.nums, f.weight
		}
		g.grade = max(g.grade, f.grade)
		added[i] = append(added[i], f.members...)
		g.more += f.more
		g.joined += f.joined + 1
		var more int
		g.spans, more = mergeSpans(append(slices.Clone(g.spans), f.spans...))
		if more > 0 {
			g.nums = append(slices.DeleteFunc(slices.Clone(g.nums), func(n num) bool { return n.key == nSpansMore }), num{nSpansMore, int64(more)})
		}
	}
	for i, ids := range added {
		out[i].members = union(out[i].members, sortedIDs(ids))
	}
	return out
}

// union joins two sorted lists of distinct IDs into a new one.
func union(a, b []engine.FlowID) []engine.FlowID {
	out := make([]engine.FlowID, 0, len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		switch {
		case a[0] < b[0]:
			out, a = append(out, a[0]), a[1:]
		case a[0] > b[0]:
			out, b = append(out, b[0]), b[1:]
		default:
			out, a, b = append(out, a[0]), a[1:], b[1:]
		}
	}
	return append(append(out, a...), b...)
}
