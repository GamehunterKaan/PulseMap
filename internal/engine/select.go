package engine

import "sync"

// Selection is the endpoints, conversations or flows picked (D89): one kind at a time in the UI;
// the engine takes the union of whatever is set. An endpoint selects every flow with it at
// either end, a conversation every flow in it.
type Selection struct {
	Endpoints     []EndpointID
	Conversations []ConversationID
	Flows         []FlowID
}

// Select returns a view of v's packets that also belong to s: selected and matching v's filter,
// if any (D89(4)). It starts no pass and evaluates nothing up front: a flow is looked up when a
// query first meets it, at a few nanoseconds each. Its queries scan, using no block totals, so
// Activity on it costs what a windowed FlowActivity does. Its Progress is v's. Select on a
// selection view selects from the view that one was made from.
func (v *View) Select(s Selection) *View {
	if v.sel != nil {
		v = v.parent
	}
	sel := &selection{eps: idSet(s.Endpoints, tableCaps.endpoints), convs: idSet(s.Conversations, tableCaps.conversations),
		flows: idSet(s.Flows, tableCaps.flows)}
	return &View{x: v.x, pass: v.pass, sel: sel, parent: v}
}

// idSet marks ids in a slice indexed by ID; an ID past the table's cap (D34) can't name anything.
func idSet[T ~uint32](ids []T, limit int) []bool {
	var b []bool
	for _, id := range ids {
		if int(id) >= limit {
			continue
		}
		if int(id) >= len(b) {
			b = append(b, make([]bool, int(id)+1-len(b))...)
		}
		b[id] = true
	}
	return b
}

// selection is a selection view's ID sets and which flows they select, extended as queries meet
// new flows. mu is a leaf.
type selection struct {
	eps, convs, flows []bool
	mu                sync.Mutex
	member            []bool // per flow evaluated so far: selected
}

func has(b []bool, id uint32) bool { return int(id) < len(b) && b[id] }

// mask combines the selection with the filter's flow set fs (nil: no filter) into the flow set
// a query masks by. Under x.mu (read).
func (s *selection) mask(x *index, fs flowSet) flowSet {
	s.mu.Lock()
	for f := len(s.member); f < len(x.flows); f++ {
		fl := &x.flows[f]
		s.member = append(s.member, has(s.flows, uint32(f)) || has(s.convs, uint32(fl.Conv)) ||
			has(s.eps, uint32(fl.A)) || has(s.eps, uint32(fl.B)))
	}
	member := s.member[:len(x.flows)]
	s.mu.Unlock()
	out := make(flowSet, 2*len(member))
	for f, m := range member {
		if m {
			out[2*f], out[2*f+1] = fs.has(uint32(f)), fs.has(uint32(f)|fromB)
		}
	}
	return out
}
