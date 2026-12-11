package engine

import (
	"fmt"
	"net/netip"
)

// Filter is a parsed filter expression (SPEC §5): immutable and safe to share.
type Filter struct {
	match func(packetKey) bool
}

// packetKey is what a filter sees of one packet: one evaluator for the index and, later, live
// capture (D13, D67).
type packetKey struct {
	src, dst     netip.Addr
	sport, dport uint16
	ipProto      uint8
}

// FilterError says what is wrong with an expression and where: [Pos, End) are byte offsets of
// the token at fault.
type FilterError struct {
	Pos, End int
	Msg      string
}

func (e *FilterError) Error() string { return fmt.Sprintf("%s (at %d)", e.Msg, e.Pos) }

// ParseFilter parses expr. Its error is always a *FilterError.
//
// Not built yet (M1 track A, D67): every expression is refused, so nothing is built on a filter
// that silently matches everything.
func ParseFilter(expr string) (*Filter, error) {
	return nil, &FilterError{Pos: 0, End: len(expr), Msg: "filters are not built yet"}
}

// matches reports whether f matches the packets of one flow and direction; a nil f matches
// everything. Under the index's read lock.
func (f *Filter) matches(x *index, flowDir uint32) bool {
	if f == nil {
		return true
	}
	fl := x.flows[flowDir&flowMask]
	k := packetKey{src: x.endpoints[fl.A].Addr, dst: x.endpoints[fl.B].Addr, sport: fl.APort, dport: fl.BPort, ipProto: fl.IPProto}
	if flowDir&fromB != 0 {
		k.src, k.dst, k.sport, k.dport = k.dst, k.src, k.dport, k.sport
	}
	return f.match(k)
}
