package detect

import (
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
// one pass over the flow table.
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
	for j, b := range bits {
		rule := r.s.watch[idx[j]]
		need := max(rule.MinPackets, 1)
		g := map[string]grade{"low": low, "medium": medium, "high": high}[rule.Grade]
		type conv struct {
			flows []engine.FlowID
			pk    int64
		}
		var order []engine.ConversationID
		byConv := map[engine.ConversationID]*conv{}
		for i := range in.flows {
			f := engine.FlowID(i)
			var pk int64
			if b.Has(f, false) {
				pk += in.totals[i][0].Packets
			}
			if b.Has(f, true) {
				pk += in.totals[i][1].Packets
			}
			if pk == 0 {
				continue
			}
			cv := in.flows[i].Conv
			c := byConv[cv]
			if c == nil {
				c = &conv{}
				byConv[cv] = c
				order = append(order, cv)
			}
			c.flows, c.pk = append(c.flows, f), c.pk+pk
		}
		for _, cv := range order {
			c := byConv[cv]
			if c.pk < need {
				continue
			}
			r.add(finding{kind: kind, grade: g, rule: uint16(idx[j]), subject: engine.Selection{Conversations: []engine.ConversationID{cv}},
				members: c.flows, spans: []engine.Window{in.spanOf(c.flows)}, weight: c.pk,
				nums: []num{{nPackets, c.pk}, {nFlows, int64(len(c.flows))}}})
		}
	}
}
