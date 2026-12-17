package detect

import (
	"container/heap"
	"log"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// CheckWatch reports whether expr can be a watch rule: a filter the grammar accepts that doesn't
// use `finding` (K5). The error is an *engine.FilterError whose Pos and End mark the part to
// underline.
func CheckWatch(expr string) error {
	f, err := engine.ParseFilter(expr)
	if err != nil {
		return err
	}
	if pos, end, ok := f.UsesFindings(); ok {
		return &engine.FilterError{Pos: pos, End: end, Msg: `a watch rule can't use "finding"`}
	}
	return nil
}

// watch runs the watch rules (D148(1), D185): one finding per rule and conversation whose flows
// it matches, made of the matched flows, its numbers the packets sent the ways that matched, at
// least the rule's MinPackets. A rule CheckWatch refuses is left out and logged; the others run in
// one pass over the flow table. Per rule, the matched packets are counted per conversation and
// only the heaviest maxPerKind conversations become findings (the kind's cap could keep no
// others); the rest are counted as omitted.
func (r *run) watch() {
	const kind = "watch"
	in := r.in
	if !r.s.on(kind) || len(r.s.watch) == 0 || in.match == nil {
		return
	}
	var fs []*engine.Filter
	var idx []int
	for i, w := range r.s.watch {
		if err := CheckWatch(w.Filter); err != nil {
			log.Printf("pulsemap: detection: watch rule %q left out: %v", w.Name, err)
			continue
		}
		f, _ := engine.ParseFilter(w.Filter)
		fs, idx = append(fs, f), append(idx, i)
	}
	if len(fs) == 0 {
		return
	}
	bits, err := in.match(r.ctx, fs)
	if err != nil {
		return // stopped, or the capture closed: the pass ends anyway
	}
	pk := make([]int64, len(in.convs))
	for j, b := range bits {
		rule := r.s.watch[idx[j]]
		need := max(rule.MinPackets, 1)
		clear(pk)
		matched := func(i int) (n int64) {
			if b.Has(engine.FlowID(i), false) {
				n += in.totals[i][0].Packets
			}
			if b.Has(engine.FlowID(i), true) {
				n += in.totals[i][1].Packets
			}
			return n
		}
		for i := range in.flows {
			pk[in.flows[i].Conv] += matched(i)
		}
		// The heaviest maxPerKind conversations at need or more, in rank's order (packets, then
		// conversation): scanning in ID order, one replaces the lightest kept only if heavier.
		top := &convHeap{}
		over := 0
		for c, n := range pk {
			if n < need {
				continue
			}
			over++
			if top.Len() < maxPerKind {
				heap.Push(top, convCount{engine.ConversationID(c), n})
			} else if n > (*top)[0].n {
				(*top)[0] = convCount{engine.ConversationID(c), n}
				heap.Fix(top, 0)
			}
		}
		r.drop(kind, over-top.Len())
		if top.Len() == 0 {
			continue
		}
		at := make(map[engine.ConversationID]int, top.Len())
		for k, cc := range *top {
			at[cc.c] = k
		}
		members := make([][]engine.FlowID, top.Len())
		for i := range in.flows {
			if k, ok := at[in.flows[i].Conv]; ok && matched(i) > 0 {
				members[k] = append(members[k], engine.FlowID(i))
			}
		}
		g := map[string]grade{"low": low, "medium": medium, "high": high}[rule.Grade]
		for k, cc := range *top {
			ms := members[k]
			r.add(finding{kind: kind, grade: g, rule: uint16(idx[j]), subject: engine.Selection{Conversations: []engine.ConversationID{cc.c}},
				members: ms, spans: []engine.Window{in.spanOf(ms)}, weight: cc.n,
				nums: []num{{nPackets, cc.n}, {nFlows, int64(len(ms))}}})
		}
	}
}

// convCount is a conversation's matched packets; convHeap keeps the lightest on top (packets,
// then the later conversation, as rank orders them).
type convCount struct {
	c engine.ConversationID
	n int64
}

type convHeap []convCount

func (h convHeap) Len() int { return len(h) }
func (h convHeap) Less(i, j int) bool {
	return h[i].n < h[j].n || (h[i].n == h[j].n && h[i].c > h[j].c)
}
func (h convHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *convHeap) Push(x any)   { *h = append(*h, x.(convCount)) }
func (h *convHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}
