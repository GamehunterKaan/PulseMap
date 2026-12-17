package detect

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// builder makes an input by hand, as the engine's tables would hold it.
type builder struct {
	in    *input
	eps   map[netip.Addr]engine.EndpointID
	convs map[[2]engine.EndpointID]engine.ConversationID
	recs  []engine.Packet
}

func newBuilder() *builder {
	return &builder{in: &input{}, eps: map[netip.Addr]engine.EndpointID{}, convs: map[[2]engine.EndpointID]engine.ConversationID{}}
}

func (b *builder) ep(addr string) engine.EndpointID {
	a := netip.MustParseAddr(addr)
	if id, ok := b.eps[a]; ok {
		return id
	}
	id := engine.EndpointID(len(b.in.endpoints))
	b.in.endpoints = append(b.in.endpoints, engine.Endpoint{ID: id, Addr: a})
	b.eps[a] = id
	return id
}

func (b *builder) conv(x, y engine.EndpointID) engine.ConversationID {
	k := [2]engine.EndpointID{min(x, y), max(x, y)}
	if id, ok := b.convs[k]; ok {
		return id
	}
	id := engine.ConversationID(len(b.in.convs))
	b.in.convs = append(b.in.convs, engine.Conversation{ID: id, A: k[0], B: k[1]})
	b.convs[k] = id
	return id
}

var protoNum = map[engine.Proto]uint8{engine.ProtoTCP: 6, engine.ProtoUDP: 17, engine.ProtoICMP: 1}

// flow adds a flow from a:ap to bb:bp first seen at `at`, with pa packets from a and pb back, of
// 100 bytes each, its packets 1 ms apart.
func (b *builder) flow(p engine.Proto, a string, ap uint16, bb string, bp uint16, at time.Duration, pa, pb int64) engine.FlowID {
	ea, eb := b.ep(a), b.ep(bb)
	id := engine.FlowID(len(b.in.flows))
	b.in.flows = append(b.in.flows, engine.Flow{ID: id, Conv: b.conv(ea, eb), IPProto: protoNum[p], Proto: p, A: ea, B: eb, APort: ap, BPort: bp})
	b.in.totals = append(b.in.totals, [2]engine.Bucket{{Packets: pa, Bytes: 100 * pa}, {Packets: pb, Bytes: 100 * pb}})
	b.in.times = append(b.in.times, engine.FlowTime{First: at, Last: at + time.Duration(pa+pb-1)*time.Millisecond})
	b.in.facts = append(b.in.facts, engine.FlowFacts{})
	b.in.span.End = max(b.in.span.End, at+time.Duration(pa+pb)*time.Millisecond)
	return id
}

func (b *builder) done() *input { return b.in }

// detectAll runs every detector with the default settings.
func detectAll(t *testing.T, in *input) []finding {
	t.Helper()
	fs, _ := detect(in, resolve(Config{}))
	return fs
}

// ofKind returns the findings of kind whose subject names any of eps (by address) or, for
// conversations, has one of eps at either end.
func ofKind(in *input, fs []finding, kind string, addrs ...string) []finding {
	var out []finding
	for _, f := range fs {
		if f.kind != kind {
			continue
		}
		if len(addrs) == 0 {
			out = append(out, f)
			continue
		}
		var names []string
		for _, e := range f.subject.Endpoints {
			names = append(names, in.endpoints[e].Addr.String())
		}
		for _, c := range f.subject.Conversations {
			names = append(names, in.endpoints[in.convs[c].A].Addr.String(), in.endpoints[in.convs[c].B].Addr.String())
		}
		for _, fl := range f.subject.Flows {
			names = append(names, in.endpoints[in.flows[fl].A].Addr.String(), in.endpoints[in.flows[fl].B].Addr.String())
		}
		for _, a := range addrs {
			if slices.Contains(names, a) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func numOf(f finding, k nkey) (int64, bool) {
	for _, n := range f.nums {
		if n.key == k {
			return n.v, true
		}
	}
	return 0, false
}

// background adds ordinary traffic: 40 clients each talking to two servers, answered.
func background(b *builder, d time.Duration) {
	for c := range 40 {
		cl := netip.AddrFrom4([4]byte{10, 0, 1, byte(10 + c)}).String()
		for i, srv := range []string{"10.0.0.2", "10.0.0.3"} {
			for k := range 5 {
				at := time.Duration(c*7+k*31+i*3) * d / 300
				b.flow(engine.ProtoTCP, cl, uint16(50000+c*10+k), srv, 443, at, 10, 12)
			}
		}
		b.flow(engine.ProtoUDP, cl, uint16(40000+c), "10.0.0.2", 53, time.Duration(c)*d/50, 2, 2)
	}
}

func (b *builder) times(f engine.FlowID, first, last time.Duration) {
	b.in.times[f] = engine.FlowTime{First: first, Last: last}
	b.in.span.End = max(b.in.span.End, last+1)
}

func (b *builder) bytes(f engine.FlowID, a, back int64) {
	b.in.totals[f][0].Bytes, b.in.totals[f][1].Bytes = a, back
}

func (b *builder) ipProto(f engine.FlowID, n uint8) {
	b.in.flows[f].IPProto, b.in.flows[f].Proto = n, engine.ProtoOther
}

// check asserts that each address has (or hasn't) a finding of kind.
func check(t *testing.T, in *input, fs []finding, kind string, want map[string]bool) {
	t.Helper()
	for addr, w := range want {
		if got := ofKind(in, fs, kind, addr); (len(got) > 0) != w {
			t.Errorf("%s for %s: %d findings, want any: %v", kind, addr, len(got), w)
		}
	}
}

// pkts records rate packets a second on f, from its A, during [from, from+d).
func (b *builder) pkts(f engine.FlowID, from, d time.Duration, rate int) {
	n := int(int64(rate) * int64(d) / int64(time.Second))
	conv := b.in.convs[b.in.flows[f].Conv]
	for i := range n {
		at := from + time.Duration(int64(i)*int64(d)/int64(n))
		b.recs = append(b.recs, engine.Packet{Offset: at, Size: 100, Flow: f, Conv: conv.ID, Proto: b.in.flows[f].Proto, AtoB: b.in.flows[f].A == conv.A})
		b.in.span.End = max(b.in.span.End, at+1)
		b.in.times[f].First, b.in.times[f].Last = min(b.in.times[f].First, at), max(b.in.times[f].Last, at)
	}
}

// scanReady sorts the packets into time order and serves them to the record scan.
func (b *builder) scanReady() *input {
	recs := b.recs
	slices.SortStableFunc(recs, func(x, y engine.Packet) int { return cmp.Compare(x.Offset, y.Offset) })
	b.in.scan = func(ctx context.Context, fn func([]engine.Packet) bool) error {
		for i := 0; i < len(recs); i += 4096 {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !fn(slices.Clone(recs[i:min(i+4096, len(recs))])) {
				return nil
			}
		}
		return nil
	}
	return b.in
}

// seen sets the Seen bits each way of f: a from its A, back from its B.
func (b *builder) seen(f engine.FlowID, a, back uint16) {
	b.in.facts[f].Dir[0].Seen, b.in.facts[f].Dir[1].Seen = a, back
}
