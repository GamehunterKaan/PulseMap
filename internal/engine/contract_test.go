package engine

import (
	"bytes"
	"encoding/binary"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Tests of D61's and D62's additions to the contract (SPEC §2.1).

// v4 builds an Ethernet IPv4 frame from a.b.c.d-style last octets.
func v4(src, dst byte, proto byte, l4 []byte) []byte {
	b := ipv4(proto, l4)
	b[15], b[19] = src, dst
	return eth(0x0800, b)
}

// flowCapture is a pcap with known flows; times are 1 ms apart.
//
//	1: .1:1000 → .2:80 tcp      flow 0 (A = .1)
//	2: .2:80   → .1:1000 tcp    flow 0, from B
//	3: .3:5000 → .1:53 udp      flow 1, conversation 1 (.1 has the lower ID)
//	4: arp                      non-IP, still frame 4
//	5: .1      → .2 icmp        flow 2, conversation 0
//	6: .1 → .2 tcp later fragment: flow 3, ports 0
//	7: .1:1000 → .2:80 tcp      flow 0
func flowCapture(t testing.TB) []byte {
	frag := ipv4(6, []byte{1, 2})
	binary.BigEndian.PutUint16(frag[6:8], 100)
	frag[15], frag[19] = 1, 2
	frames := [][]byte{
		v4(1, 2, 6, ports(1000, 80, 20)),
		v4(2, 1, 6, ports(80, 1000, 20)),
		v4(3, 1, 17, ports(5000, 53, 8)),
		eth(0x0806, make([]byte, 28)),
		v4(1, 2, 1, []byte{8, 0, 0, 0}),
		eth(0x0800, frag),
		v4(1, 2, 6, ports(1000, 80, 20)),
	}
	var buf bytes.Buffer
	w := pcapgo.NewWriterNanos(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, f := range frames {
		ci := gopacket.CaptureInfo{Timestamp: t0.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(f), Length: len(f) + 100}
		if err := w.WritePacket(ci, f); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestFlows(t *testing.T) {
	c := openBytes(t, flowCapture(t))
	eps, convs, flows := c.Endpoints(), c.Conversations(), c.Flows()
	if len(eps) != 3 || len(convs) != 2 || len(flows) != 4 {
		t.Fatalf("endpoints %d, conversations %d, flows %d; want 3, 2, 4", len(eps), len(convs), len(flows))
	}
	want := []Flow{
		{ID: 0, Conv: 0, IPProto: 6, Proto: ProtoTCP, A: 0, B: 1, APort: 1000, BPort: 80},
		{ID: 1, Conv: 1, IPProto: 17, Proto: ProtoUDP, A: 2, B: 0, APort: 5000, BPort: 53},
		{ID: 2, Conv: 0, IPProto: 1, Proto: ProtoICMP, A: 0, B: 1},
		{ID: 3, Conv: 0, IPProto: 6, Proto: ProtoTCP, A: 0, B: 1},
	}
	for i, f := range flows {
		if f != want[i] {
			t.Errorf("flow %d = %+v, want %+v", i, f, want[i])
		}
	}
	var got []Packet
	c.Packets(c.Span(), func(p Packet) bool { got = append(got, p); return true })
	wantP := []struct {
		frame uint64
		flow  FlowID
		atob  bool
	}{{1, 0, true}, {2, 0, false}, {3, 1, false}, {5, 2, true}, {6, 3, true}, {7, 0, true}}
	if len(got) != len(wantP) {
		t.Fatalf("%d packets, want %d", len(got), len(wantP))
	}
	for i, w := range wantP {
		p := got[i]
		if p.Frame != w.frame || p.Flow != w.flow || p.AtoB != w.atob || p.Conv != flows[w.flow].Conv || p.Proto != flows[w.flow].Proto {
			t.Errorf("packet %d = %+v, want frame %d flow %d AtoB %v", i, p, w.frame, w.flow, w.atob)
		}
	}
	if want := uint32(len(v4(1, 2, 6, ports(1000, 80, 20)))) + 100; got[0].Size != want {
		t.Errorf("size %d, want the wire length %d", got[0].Size, want)
	}
	// Packet 3 was sent by .3: its flow's A, but its conversation's B.
	if p, f := got[2], flows[1]; p.AtoB != (f.A == convs[f.Conv].A) {
		t.Errorf("sent by flow A iff AtoB == (flow.A == conv.A): %+v, %+v", p, f)
	}
}

// The totals path (whole span) and the scan path (a window) must agree.
func TestActivityTotalsMatchScan(t *testing.T) {
	for _, name := range []string{"small.pcap", "small.pcapng", "malformed.pcap"} {
		c, _ := openTestdata(t, name)
		span := c.Span()
		inner := Window{span.Start, span.End - 1} // not the whole span: scanned
		last := Window{span.End - 1, span.End}
		sum := func(a []ConversationActivity) map[ConversationID]Bucket {
			m := map[ConversationID]Bucket{}
			for _, x := range a {
				b := m[x.Conv]
				b.Packets += x.Packets
				b.Bytes += x.Bytes
				m[x.Conv] = b
			}
			return m
		}
		whole := sum(c.ConversationActivity(span))
		parts := sum(append(c.ConversationActivity(inner), c.ConversationActivity(last)...))
		if len(whole) != len(parts) {
			t.Fatalf("%s: %d conversations from totals, %d from scans", name, len(whole), len(parts))
		}
		for k, v := range whole {
			if parts[k] != v {
				t.Errorf("%s: conversation %d totals %+v, scans %+v", name, k, v, parts[k])
			}
		}
		var fp, fs int64
		for _, a := range c.FlowActivity(span) {
			fp += a.Packets
		}
		for _, a := range append(c.FlowActivity(inner), c.FlowActivity(last)...) {
			fs += a.Packets
		}
		if fp != c.Stats().IP || fs != fp {
			t.Errorf("%s: flow packets totals %d scans %d, want %d", name, fp, fs, c.Stats().IP)
		}
	}
}

func TestPulses(t *testing.T) {
	c := openBytes(t, flowCapture(t))
	span := c.Span()
	res := c.Pulses(time.Millisecond, 0, 100)
	ps := res.Pulses
	if res.Sample != 1 {
		t.Fatalf("sample %d on a tiny capture", res.Sample)
	}
	var n int64
	for i, p := range ps {
		n += p.Packets
		if i > 0 && ps[i-1].Slice > p.Slice {
			t.Fatalf("not sorted by slice: %+v", ps)
		}
	}
	if n != c.Stats().IP {
		t.Fatalf("pulses count %d packets, want %d", n, c.Stats().IP)
	}
	// Frames 1 and 2 are 1 ms apart, so in slices 0 and 1 of a 1 ms grid.
	if ps[0].Slice != 0 || !ps[0].AtoB || ps[1].Slice != 1 || ps[1].AtoB {
		t.Errorf("first pulses %+v", ps[:2])
	}
	for _, r := range []PulseSlices{c.Pulses(time.Millisecond, 0, 0), c.Pulses(0, 0, 3), c.Pulses(time.Millisecond, 1000, 3), c.Pulses(time.Millisecond, -5, 5)} {
		if len(r.Pulses) != 0 || r.Sample != 1 {
			t.Errorf("no slices, no width or slices outside the span: %+v", r)
		}
	}
	if span.End > 6*time.Millisecond+1 {
		t.Fatalf("span %+v", span)
	}
}

// TestPulsesOrder: in a slice, by conversation, then B to A before A to B, then by protocol, whether
// one chunk or the tail holds the slice or several do (#94).
func TestPulsesOrder(t *testing.T) {
	pkts := []timed{{0, v4(1, 2, 17, ports(1, 2, 8))}, {1, v4(1, 2, 1, []byte{8, 0, 0, 0})}, {2, v4(2, 1, 17, ports(2, 1, 8))},
		{3, v4(3, 1, 17, ports(1, 2, 8))}, {4, v4(1, 3, 17, ports(2, 1, 8))},
		{time.Second, v4(1, 2, 17, ports(1, 2, 8))}}
	want := []Pulse{{0, 0, false, ProtoUDP, 1}, {0, 0, true, ProtoUDP, 1}, {0, 0, true, ProtoICMP, 1},
		{0, 1, false, ProtoUDP, 1}, {0, 1, true, ProtoUDP, 1}, {1, 0, true, ProtoUDP, 1}}
	one := openBytes(t, pcapOf(t, pkts...))
	if got := one.Pulses(time.Second, 0, 2).Pulses; !slices.Equal(got, want) {
		t.Errorf("one chunk: %+v, want %+v", got, want)
	}
	one.x.tail = append(one.x.tail, one.x.readBlock(0, 0)...) // each slice again, after the other: merged
	for i := range want {
		want[i].Packets = 2
	}
	if got := one.Pulses(time.Second, 0, 2).Pulses; !slices.Equal(got, want) {
		t.Errorf("a chunk and the tail: %+v, want %+v", got, want)
	}
}

func TestCancelKeepsWhatIsIndexed(t *testing.T) {
	c, err := open(io.MultiReader(bytes.NewReader(mustRead(t, "../../testdata/small.pcap")), endless{}), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for c.Stats().Frames < 1000 {
		time.Sleep(time.Millisecond)
	}
	c.Cancel()
	p, s := c.Progress(), c.Stats()
	if !p.Done || !p.Cancelled || s.IP == 0 || len(c.Endpoints()) == 0 {
		t.Fatalf("after Cancel: progress %+v, stats %+v; want done, cancelled, packets kept", p, s)
	}
	changes := c.Changes()
	c.Close()
	if c.Changes() == changes || len(c.Endpoints()) != 0 || len(c.ConversationActivity(c.Span())) != 0 || c.Activity(c.Span(), 4)[0].Packets != 0 {
		t.Fatal("after Close: queries must be empty and Changes must move")
	}
}

func TestFilteredView(t *testing.T) {
	c := openBytes(t, flowCapture(t))
	if c.Filter(nil) != c.View {
		t.Fatal("Filter(nil) must be the capture's own view")
	}
	tcpTo80, err := ParseFilter("tcp dst port 80")
	if err != nil {
		t.Fatal(err)
	}
	v := c.Filter(tcpTo80)
	waitDone(t, v)
	var frames []uint64
	v.Packets(v.Span(), func(p Packet) bool { frames = append(frames, p.Frame); return true })
	if len(frames) != 2 || frames[0] != 1 || frames[1] != 7 {
		t.Fatalf("filtered frames %v, want [1 7]", frames)
	}
	if a := v.FlowActivity(v.Span()); len(a) != 1 || a[0].Flow != 0 || a[0].Packets != 2 {
		t.Errorf("filtered flow totals %+v, want flow 0 with 2 packets", a)
	}
	if a := v.ConversationActivity(Window{0, 2 * time.Millisecond}); len(a) != 1 || a[0].Packets != 1 {
		t.Errorf("filtered conversation activity in a window %+v, want 1 packet", a)
	}
	if len(v.Flows()) != 4 || v.Span() != c.Span() {
		t.Error("a filtered view shares its capture's tables and span")
	}
}

// Readers on other goroutines while indexing runs: CI's -race checks this (D24).
func TestQueriesWhileIndexing(t *testing.T) {
	c, err := open(io.MultiReader(bytes.NewReader(mustRead(t, "../../testdata/small.pcapng")), bytes.NewReader(nil)), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f, err := ParseFilter("udp or src net 192.168.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	fv := c.Filter(f) // its pass runs alongside indexing and the queries
	sv, fsv := c.Select(Selection{Endpoints: []EndpointID{0, 1}}), fv.Select(Selection{Conversations: []ConversationID{0}})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !c.Progress().Done {
				for _, v := range []*View{c.View, fv, sv, fsv} {
					span := v.Span()
					_ = v.Endpoints()
					_ = v.Flows()
					_ = v.Activity(span, 50)
					_ = v.ProtocolActivity(span)
					_ = v.ConversationActivity(span)
					_ = v.FlowActivity(Window{span.Start, span.End / 2})
					_ = v.Pulses(span.End/16+1, 0, 16)
					v.Packets(span, func(Packet) bool { return true })
					_ = v.Changes()
					_ = v.Progress()
				}
			}
		}()
	}
	c.Wait()
	wg.Wait()
}

// Past a table's cap, packets are counted as untracked and not indexed (D34).
func TestTableCaps(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		eps, convs, flows     int
		wantIP, wantUntracked int64
		wantFlows             int
		wantCapped            uint8
		wantAt                time.Duration
	}{
		{"endpoints", 2, 100, 100, 5, 1, 3, CappedEndpoints, 2 * time.Millisecond}, // .3 doesn't fit: packet 3 untracked
		{"conversations", 100, 1, 100, 5, 1, 3, CappedConversations, 2 * time.Millisecond},
		{"flows", 100, 100, 2, 4, 2, 2, CappedFlows, 4 * time.Millisecond}, // icmp and the fragment don't fit
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer SetTableCapsForTest(tc.eps, tc.convs, tc.flows)()
			c := openBytes(t, flowCapture(t))
			s := c.Stats()
			if s.IP != tc.wantIP || s.Untracked != tc.wantUntracked || len(c.Flows()) != tc.wantFlows {
				t.Fatalf("stats %+v, flows %d; want IP %d, untracked %d, flows %d", s, len(c.Flows()), tc.wantIP, tc.wantUntracked, tc.wantFlows)
			}
			if s.Frames != s.IP+s.NonIP+s.Untracked+s.MalformedTotal() {
				t.Fatalf("frames don't add up: %+v", s)
			}
			if s.Capped != tc.wantCapped || s.CappedAt != tc.wantAt {
				t.Errorf("capped %d at %v, want %d at %v", s.Capped, s.CappedAt, tc.wantCapped, tc.wantAt)
			}
			var n int64
			for _, a := range c.FlowActivity(c.Span()) {
				n += a.Packets
			}
			if n != s.IP {
				t.Fatalf("flow totals %d, want %d", n, s.IP)
			}
		})
	}
}

// Flow and conversation activity split each way equal a walk of every packet, over the whole
// span (totals) and a smaller window (a scan), filtered too; each flow's first and last packet
// are its own in the whole capture, whatever the window (E2, D124).
func TestActivityDirectionsAndFlowTimes(t *testing.T) {
	c := openBytes(t, mustRead(t, "../../testdata/flows.pcapng")) // replies: packets from B
	f, err := ParseFilter("udp or icmp")
	if err != nil {
		t.Fatal(err)
	}
	fv := c.Filter(f)
	waitDone(t, fv)
	flows, convs := c.Flows(), c.Conversations()
	times := map[FlowID][2]time.Duration{}
	c.Packets(c.Span(), func(p Packet) bool {
		ft, ok := times[p.Flow]
		if !ok {
			ft = [2]time.Duration{p.Offset, p.Offset}
		}
		times[p.Flow] = [2]time.Duration{min(ft[0], p.Offset), max(ft[1], p.Offset)}
		return true
	})
	span := c.Span()
	var fromB, convB int64
	for _, v := range []*View{c.View, fv} {
		for _, w := range []Window{span, {span.Start + (span.End-span.Start)/7, span.End / 2}} {
			wantF := map[FlowID][2]Bucket{}
			wantC := map[ConversationID][2]Bucket{}
			v.Packets(w, func(p Packet) bool {
				fl := flows[p.Flow]
				sender := convs[p.Conv].B
				if p.AtoB {
					sender = convs[p.Conv].A
				}
				fd, cd := 1, 1
				if sender == fl.A {
					fd = 0
				}
				if p.AtoB {
					cd = 0
				}
				bf, bc := wantF[p.Flow], wantC[p.Conv]
				bf[fd].Packets++
				bf[fd].Bytes += int64(p.Size)
				bc[cd].Packets++
				bc[cd].Bytes += int64(p.Size)
				wantF[p.Flow], wantC[p.Conv] = bf, bc
				return true
			})
			fa := v.FlowActivity(w)
			if len(fa) != len(wantF) || len(fa) == 0 {
				t.Fatalf("window %+v: %d flows, want %d", w, len(fa), len(wantF))
			}
			for _, a := range fa {
				want := wantF[a.Flow]
				if a.FromA != want[0] || a.FromB != want[1] || a.Packets != want[0].Packets+want[1].Packets || a.Bytes != want[0].Bytes+want[1].Bytes {
					t.Fatalf("window %+v flow %d: %+v, want %+v", w, a.Flow, a, want)
				}
				fromB += a.FromB.Packets
				if tm := times[a.Flow]; a.First != tm[0] || a.Last != tm[1] {
					t.Fatalf("flow %d seen %v–%v, want %v–%v", a.Flow, a.First, a.Last, tm[0], tm[1])
				}
			}
			ca := v.ConversationActivity(w)
			if len(ca) != len(wantC) {
				t.Fatalf("window %+v: %d conversations, want %d", w, len(ca), len(wantC))
			}
			for _, a := range ca {
				want := wantC[a.Conv]
				if a.FromA != want[0] || a.FromB != want[1] || a.Packets != want[0].Packets+want[1].Packets || a.Bytes != want[0].Bytes+want[1].Bytes {
					t.Fatalf("window %+v conversation %d: %+v, want %+v", w, a.Conv, a, want)
				}
				convB += a.FromB.Packets
			}
		}
	}
	if fromB == 0 || convB == 0 {
		t.Fatalf("no packets sent by a flow's B (%d) or a conversation's B (%d): directions untested", fromB, convB)
	}
}
