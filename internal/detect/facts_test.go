package detect

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func TestOpener(t *testing.T) {
	const (
		syn, synack, data, rst = engine.SeenSYN, engine.SeenSYNACK | engine.SeenACKOnly, engine.SeenData | engine.SeenACKOnly, engine.SeenRST
	)
	cases := []struct {
		name         string
		proto        engine.Proto
		aPort, bPort uint16
		a, b         uint16
		want         int
	}{
		{"A sent the SYN", engine.ProtoTCP, 50000, 80, syn | data, synack | data, 0},
		{"B sent the SYN, A seen first", engine.ProtoTCP, 80, 50000, synack | data, syn | data, 1},
		{"both sent a SYN", engine.ProtoTCP, 80, 50000, syn, syn, 0},
		{"no SYN, data both ways, A on a well-known port", engine.ProtoTCP, 443, 52000, data, data, 1},
		{"no SYN, data both ways, both ports high", engine.ProtoTCP, 8443, 52000, data, data, 0},
		{"no SYN, a probe from port 80 answered by RST", engine.ProtoTCP, 80, 52000, engine.SeenNull, rst, 0},
		{"no SYN, a SYN-ACK and then data from A alone", engine.ProtoTCP, 443, 52000, engine.SeenSYNACK | engine.SeenData, 0, 1},
		{"no SYN, a SYN-ACK and then data from B, A seen first", engine.ProtoTCP, 443, 52000, data, synack | data, 0},
		{"no SYN, a SYN-ACK and then FIN from A", engine.ProtoTCP, 8443, 52000, engine.SeenSYNACK | engine.SeenFIN, 0, 1},
		{"no SYN, bare SYN-ACKs from A (a probe)", engine.ProtoTCP, 443, 52000, engine.SeenSYNACK, 0, 0},
		{"no SYN, bare SYN-ACKs from A answered by RST", engine.ProtoTCP, 443, 52000, engine.SeenSYNACK, rst, 0},
		{"UDP from port 53 keeps D31", engine.ProtoUDP, 53, 40000, 0, 0, 0},
	}
	for _, c := range cases {
		fl := engine.Flow{Proto: c.proto, APort: c.aPort, BPort: c.bPort}
		ff := engine.FlowFacts{Dir: [2]engine.DirFacts{{Seen: c.a}, {Seen: c.b}}}
		if got := opener(&fl, &ff); got != c.want {
			t.Errorf("%s: opener %d, want %d", c.name, got, c.want)
		}
	}
}

func TestRefused(t *testing.T) {
	b := newBuilder()
	tcpRST := b.flow(engine.ProtoTCP, "10.99.1.1", 40000, "10.0.0.10", 1, 0, 1, 1)
	b.seen(tcpRST, engine.SeenSYN, engine.SeenRST)
	open := b.flow(engine.ProtoTCP, "10.99.1.1", 40000, "10.0.0.10", 2, 0, 2, 2)
	b.seen(open, engine.SeenSYN|engine.SeenRST, engine.SeenSYNACK) // the scanner's own RST after a SYN-ACK
	reset := b.flow(engine.ProtoTCP, "10.0.1.1", 50000, "10.0.0.10", 443, 0, 5, 5)
	b.seen(reset, engine.SeenSYN|engine.SeenData, engine.SeenSYNACK|engine.SeenData|engine.SeenRST)
	icmp := b.flow(engine.ProtoICMP, "10.0.1.1", 0, "10.0.0.10", 0, 0, 1, 1)
	b.seen(icmp, engine.SeenEchoRequest, engine.SeenUnreachable) // the same bit as SeenRST
	in := b.done()
	for _, c := range []struct {
		name     string
		f        engine.FlowID
		refused  bool
		answered bool
	}{
		{"SYN answered by RST alone", tcpRST, true, false},
		{"SYN-ACK back, the scanner resets", open, false, true},
		{"a connection reset after data", reset, false, true},
		{"ICMP answered by an unreachable", icmp, false, true},
	} {
		if r, a := in.refused(c.f), in.answered(c.f); r != c.refused || a != c.answered {
			t.Errorf("%s: refused %v answered %v, want %v %v", c.name, r, a, c.refused, c.answered)
		}
	}
}

// A port scan answered mostly by RST is a scan; one answered mostly by SYN-ACK is not.
func TestScanRefusedIsUnanswered(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	probe := func(src, dst string, n, refused, open int) {
		for i := range n {
			f := b.flow(engine.ProtoTCP, src, 40000, dst, uint16(1+i), 10*time.Second+time.Duration(i)*50*time.Millisecond, 1, 1)
			switch {
			case i < refused:
				b.seen(f, engine.SeenSYN, engine.SeenRST)
			case i < refused+open:
				b.seen(f, engine.SeenSYN|engine.SeenRST, engine.SeenSYNACK)
			default:
				b.in.totals[f][1] = engine.Bucket{}
				b.seen(f, engine.SeenSYN, 0)
			}
		}
	}
	probe("10.99.1.1", "10.0.0.10", 100, 90, 5) // the cases doc's scan.port
	probe("10.99.1.3", "10.0.0.15", 100, 5, 90) // near miss: the ports are open
	in := b.done()
	fs := detectAll(t, in)
	got := ofKind(in, fs, "scan.port", "10.99.1.1")
	if len(got) != 1 {
		t.Fatalf("scan.port for 10.99.1.1: %d findings, want 1", len(got))
	}
	if v, _ := numOf(got[0], nUnanswered); v != 950_000 {
		t.Errorf("unanswered %d ppm, want 950000", v)
	}
	check(t, in, fs, "scan.port", map[string]bool{"10.99.1.3": false})
}

const (
	syn    = engine.SeenSYN
	synack = engine.SeenSYNACK
	ack    = engine.SeenACKOnly
	data   = engine.SeenData | engine.SeenACKOnly
	rst    = engine.SeenRST
)

// tcp adds a TCP flow whose opener sent o and whose other side sent back, a packet per bit set.
func (b *builder) tcp(src string, sport uint16, dst string, dport uint16, at time.Duration, o, back uint16) engine.FlowID {
	pb := int64(0)
	if back != 0 {
		pb = int64(1 + popcount(back))
	}
	f := b.flow(engine.ProtoTCP, src, sport, dst, dport, at, int64(1+popcount(o)), pb)
	b.seen(f, o, back)
	return f
}

func popcount(x uint16) int {
	n := 0
	for ; x != 0; x &= x - 1 {
		n++
	}
	return n
}

func host(net string, i int) string { return fmt.Sprintf("%s.%d.%d", net, i/250, 1+i%250) }

func TestConnDetectors(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	// conn.syn-flood: 2,000 spoofed sources at 500 a second for 4 s; 30 % get a SYN-ACK, never ACKed.
	for i := range 2000 {
		back := uint16(0)
		if i%10 < 3 {
			back = synack
		}
		b.tcp(host("198.18", i), 1024, "10.0.0.20", 80, 10*time.Second+time.Duration(i)*2*time.Millisecond, syn, back)
	}
	// Near miss: a load spike of 300 completed connections a second.
	for i := range 1200 {
		b.tcp(host("10.5", i), 50000, "10.0.0.21", 443, 30*time.Second+time.Duration(i)*time.Second/300, syn|data, synack|data)
	}
	// conn.half-open: 40 handshakes left after the SYN-ACK; near miss 5 among 50 completed.
	for i := range 40 {
		b.tcp("10.99.6.1", uint16(40000+i), "10.0.0.22", 22, 60*time.Second+time.Duration(i)*500*time.Millisecond, syn, synack)
	}
	for i := range 55 {
		o := uint16(syn | data)
		if i < 5 {
			o = syn
		}
		b.tcp("10.99.6.2", uint16(40000+i), "10.0.0.122", 22, 60*time.Second+time.Duration(i)*500*time.Millisecond, o, synack|data)
	}
	// conn.failed: a service that is down; near miss 4 refused among 200.
	for i := range 30 {
		b.tcp(host("10.6", i), 50001, "10.0.0.23", 8080, 90*time.Second+time.Duration(i)*time.Second, syn, rst)
	}
	for i := range 204 {
		if i < 4 {
			b.tcp(host("10.7", i), 50001, "10.0.0.24", 8080, 90*time.Second+time.Duration(i)*time.Second, syn, rst)
			continue
		}
		b.tcp(host("10.7", i), 50001, "10.0.0.24", 8080, 90*time.Second+time.Duration(i)*time.Second, syn|data, synack|data)
	}
	// Near miss: the return path is elsewhere (asymmetric routing): the openers go on without a SYN-ACK seen.
	for i := range 300 {
		b.tcp(host("10.10", i), 50003, "10.0.0.27", 443, 30*time.Second+time.Duration(i)*time.Second/150, syn|data, 0)
	}
	// conn.resets: 40 of 50 completed connections end in RST; near miss 5 of 50.
	for i := range 50 {
		back := uint16(synack | data)
		if i < 40 {
			back |= rst
		}
		b.tcp(host("10.8", i), 50002, "10.0.0.25", 443, 200*time.Second+time.Duration(i)*time.Second, syn|data, back)
		back = synack | data
		if i < 5 {
			back |= rst
		}
		b.tcp(host("10.9", i), 50002, "10.0.0.26", 443, 200*time.Second+time.Duration(i)*time.Second, syn|data, back)
		// Near miss: clients ending 40 of 50 with their own RST, the service never (D209(2)).
		open := uint16(syn | data)
		if i < 40 {
			open |= rst
		}
		b.tcp(host("10.11", i), 50002, "10.0.0.28", 443, 200*time.Second+time.Duration(i)*time.Second, open, synack|data)
	}
	in := b.done()
	fs := detectAll(t, in)
	check(t, in, fs, "conn.syn-flood", map[string]bool{"10.0.0.20": true, "10.0.0.21": false, "10.0.0.27": false})
	check(t, in, fs, "conn.failed", map[string]bool{"10.0.0.20": false, "10.0.0.23": true, "10.0.0.24": false, "10.0.0.27": false})
	check(t, in, fs, "conn.half-open", map[string]bool{"10.0.0.20": false, "10.0.0.22": true, "10.0.0.122": false})
	check(t, in, fs, "conn.resets", map[string]bool{"10.0.0.25": true, "10.0.0.26": false, "10.0.0.28": false})
	if f := ofKind(in, fs, "conn.syn-flood", "10.0.0.20"); len(f) == 1 {
		for k, want := range map[nkey]int64{nPeak: 500, nDuration: int64(4 * time.Second), nShare: 1_000_000, nSources: 2000, nPort: 80} {
			if v, _ := numOf(f[0], k); v != want {
				t.Errorf("syn-flood number %d = %d, want %d", k, v, want)
			}
		}
	}
}

func TestFlagAndPingScans(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	for i, o := range []uint16{engine.SeenNull, engine.SeenFINNoACK, engine.SeenXmas} {
		for k := range 10 {
			b.tcp("10.99.4.1", 40000, "10.0.0.13", uint16(1+i*10+k), 10*time.Second+time.Duration(i*10+k)*100*time.Millisecond, o, rst)
		}
	}
	// Near miss: connections open before the capture began, data both ways, no SYN.
	for k := range 20 {
		b.tcp("10.99.4.2", uint16(50000+k), "10.0.0.13", 9000, 0, data, data)
	}
	ping := func(src string, n, replies int) {
		for i := range n {
			f := b.flow(engine.ProtoICMP, src, 0, host("10.20", i), 0, 50*time.Second+time.Duration(i)*125*time.Millisecond, 1, 0)
			if i < replies {
				b.in.totals[f][1].Packets = 1
				b.seen(f, engine.SeenEchoRequest, engine.SeenEchoReply)
			} else {
				b.seen(f, engine.SeenEchoRequest, 0)
			}
		}
	}
	ping("10.99.2.3", 64, 20)
	ping("10.99.2.4", 20, 0)
	in := b.done()
	fs := detectAll(t, in)
	check(t, in, fs, "scan.odd-flags", map[string]bool{"10.99.4.1": true, "10.99.4.2": false})
	check(t, in, fs, "scan.ping", map[string]bool{"10.99.2.3": true, "10.99.2.4": false})
	if f := ofKind(in, fs, "scan.ping", "10.99.2.3"); len(f) == 1 {
		if v, _ := numOf(f[0], nHosts); v != 64 {
			t.Errorf("ping sweep hosts %d, want 64", v)
		}
	}
	if f := ofKind(in, fs, "scan.odd-flags", "10.99.4.1"); len(f) == 1 {
		if v, _ := numOf(f[0], nReason); v != engine.SeenNull|engine.SeenFINNoACK|engine.SeenXmas {
			t.Errorf("odd-flags reason %#x", v)
		}
	}
}

func TestRouterAdverts(t *testing.T) {
	for _, c := range []struct {
		srcs []string
		want bool
	}{{[]string{"fe80::1", "fe80::bad"}, true}, {[]string{"fe80::1"}, false}} {
		b := newBuilder()
		background(b, 500*time.Second)
		for i, s := range c.srcs {
			f := b.flow(engine.ProtoICMP, s, 0, "ff02::1", 0, time.Duration(i)*time.Second, 3, 0)
			b.seen(f, engine.SeenRouterAdvert, 0)
		}
		in := b.done()
		if got := len(ofKind(in, detectAll(t, in), "icmp-msg.router-adv", c.srcs[0])) > 0; got != c.want {
			t.Errorf("%v advertising: found %v, want %v", c.srcs, got, c.want)
		}
	}
}

func TestTTLAndHealth(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	flow := func(src string) engine.FlowID {
		f := b.tcp(src, 50000, "10.0.1.200", 445, 10*time.Second, syn|data, synack|data)
		b.in.totals[f] = [2]engine.Bucket{{Packets: 2000}, {Packets: 2000}}
		return f
	}
	injected := flow("10.0.0.38")
	b.in.facts[injected].Dir[1] = engine.DirFacts{Seen: synack | data | rst, TTLMin: 116, TTLMax: 247, RSTTTLMin: 245, RSTTTLMax: 247}
	steady := flow("10.0.0.39")
	b.in.facts[steady].Dir[1].TTLMin, b.in.facts[steady].Dir[1].TTLMax = 63, 64
	silent := flow("10.0.0.40") // no packets back: its zero TTLs mean nothing
	b.in.totals[silent][1] = engine.Bucket{}
	b.in.facts[silent].Dir[0].TTLMin, b.in.facts[silent].Dir[0].TTLMax = 64, 64
	b.in.facts[silent].Dir[1].TTLMax = 200
	moved := flow("10.0.0.41") // one starting TTL, 12 hops apart: the path changed
	b.in.facts[moved].Dir[1].TTLMin, b.in.facts[moved].Dir[1].TTLMax = 40, 52
	nat := flow("10.0.0.42") // a Linux and a Windows host behind one NAT, one port pair, no RST
	b.in.facts[nat].Dir[1].TTLMin, b.in.facts[nat].Dir[1].TTLMax = 54, 117
	natRST := flow("10.0.0.43") // the same, the Windows host ending with its own RST
	b.in.facts[natRST].Dir[1] = engine.DirFacts{Seen: synack | data | rst, TTLMin: 54, TTLMax: 117, RSTTTLMin: 117, RSTTTLMax: 117}

	health := func(src string, h engine.Health) { b.in.facts[flow(src)].Health[0] = h }
	health("10.0.1.18", engine.Health{Resent: 200}) // 10 %
	health("10.0.1.19", engine.Health{Resent: 20})  // 1 %
	health("10.0.1.20", engine.Health{ZeroWindow: 50})
	health("10.0.1.21", engine.Health{ZeroWindow: 2})
	health("10.0.1.22", engine.Health{DupACK: 100})
	health("10.0.1.23", engine.Health{DupACK: 3})
	flood := flow("10.0.1.24") // SYNs sent again to no one: a failed connection's, not health's
	b.in.facts[flood].Health[0] = engine.Health{Resent: 1999}
	b.in.facts[flood].Dir = [2]engine.DirFacts{{Seen: engine.SeenSYN}, {}}
	b.in.totals[flood] = [2]engine.Bucket{{Packets: 2000, Bytes: 120_000}, {}}
	in := b.done()
	in.stats.IP = 100_000
	fs := detectAll(t, in)
	check(t, in, fs, "header.ttl", map[string]bool{"10.0.0.38": true, "10.0.0.39": false, "10.0.0.40": false, "10.0.0.41": true, "10.0.0.42": false, "10.0.0.43": false})
	check(t, in, fs, "health.resent", map[string]bool{"10.0.1.18": true, "10.0.1.19": false, "10.0.1.24": false})
	check(t, in, fs, "health.zero-window", map[string]bool{"10.0.1.20": true, "10.0.1.21": false})
	check(t, in, fs, "health.dup-ack", map[string]bool{"10.0.1.22": true, "10.0.1.23": false})

	in.stats.Repeats = in.tcpPackets() / 2 // every TCP packet captured twice: health is not shown
	fs = detectAll(t, in)
	check(t, in, fs, "health.resent", map[string]bool{"10.0.1.18": false})
	if len(ofKind(in, fs, "context.repeats")) != 1 {
		t.Error("no context.repeats with half the packets repeated")
	}
}

func TestCaptureStats(t *testing.T) {
	for _, c := range []struct {
		name                string
		backwards           int64 // per 100,000 IP packets
		repeats             int64 // per 100,000 TCP packets
		order, twice, trust bool
	}{
		{"5 % backwards", 5_000, 0, true, false, false},
		{"0.1 % backwards", 100, 0, false, false, true},
		{"every TCP packet twice, TCP 40 % of the capture", 0, 50_000, false, true, false},
		{"1 % repeats, real retransmissions", 0, 1_000, false, false, true},
	} {
		b := newBuilder()
		background(b, 500*time.Second)
		in := b.done()
		tcp := in.tcpPackets()
		ip := tcp * 5 / 2
		in.stats = engine.Stats{IP: ip, Backwards: c.backwards * ip / 100_000, Repeats: c.repeats * tcp / 100_000}
		fs := detectAll(t, in)
		if got := len(ofKind(in, fs, "context.out-of-order")) > 0; got != c.order {
			t.Errorf("%s: out-of-order %v, want %v", c.name, got, c.order)
		}
		if got := len(ofKind(in, fs, "context.repeats")) > 0; got != c.twice {
			t.Errorf("%s: repeats %v, want %v", c.name, got, c.twice)
		}
		if got := healthReliable(in.stats, tcp); got != c.trust {
			t.Errorf("%s: healthReliable %v, want %v", c.name, got, c.trust)
		}
	}
}

func TestTableFullFromCap(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	in := b.done()
	in.stats.Frames, in.stats.Untracked, in.stats.Capped, in.stats.CappedAt = 10_000, 1_000, engine.CappedFlows, 300*time.Second
	got := ofKind(in, detectAll(t, in), "context.table-full")
	if len(got) != 1 || got[0].spans[0].Start != 300*time.Second {
		t.Fatalf("table-full %+v, want one from 300 s", got)
	}
	if v, _ := numOf(got[0], nReason); v != engine.CappedFlows {
		t.Errorf("tables full %d", v)
	}
}

// More sources than a subject holds: the first 4,096 are the subject, the count is whole.
func TestRouterAdvertsPastTheSubjectCap(t *testing.T) {
	b := newBuilder()
	for i := range 5000 {
		f := b.flow(engine.ProtoICMP, fmt.Sprintf("fe80::%x", i+1), 0, "ff02::1", 0, time.Duration(i)*time.Millisecond, 1, 0)
		b.seen(f, engine.SeenRouterAdvert, 0)
	}
	in := b.done()
	got := ofKind(in, detectAll(t, in), "icmp-msg.router-adv")
	if len(got) != 1 || len(got[0].subject.Endpoints) != maxIDs {
		t.Fatalf("%d findings, want one with %d subject endpoints", len(got), maxIDs)
	}
	if v, _ := numOf(got[0], nSources); v != 5000 {
		t.Errorf("sources %d, want 5000", v)
	}
}

// One finding a flow on every flow: the pass keeps the heaviest 1,000 and counts the rest, with
// no more than a few thousand held at once.
func TestPerFlowKindsStayBounded(t *testing.T) {
	b := newBuilder()
	for i := range 10_000 {
		f := b.tcp(host("10.30", i), 50000, "10.0.0.50", 443, time.Duration(i)*time.Millisecond, syn|data, synack|data)
		b.in.facts[f].Dir[1].TTLMin, b.in.facts[f].Dir[1].TTLMax = 10, uint8(20+i%40)
	}
	in := b.done()
	r := &run{ctx: context.Background(), in: in, s: resolve(Config{})}
	r.ttls()
	if len(r.out) > pending {
		t.Errorf("%d findings held, want at most %d", len(r.out), pending)
	}
	fs, om := detect(in, resolve(Config{}))
	got := ofKind(in, fs, "header.ttl")
	if len(got) != maxPerKind || om["header.ttl"] != 10_000-maxPerKind {
		t.Fatalf("kept %d, omitted %d; want %d and %d", len(got), om["header.ttl"], maxPerKind, 10_000-maxPerKind)
	}
	for _, f := range got {
		if f.weight < 46 { // spreads run 10–49, 250 flows each: the widest 1,000 are 46 and up
			t.Fatalf("kept a spread of %d", f.weight)
		}
	}
}

// A SYN carrying data (hping3 -d, TCP Fast Open) or FIN doesn't complete its connection: only a
// packet after the SYNs does (#68, D180(3)).
func TestSYNWithDataIsNotCompleted(t *testing.T) {
	const synData = engine.SeenSYN | engine.SeenData
	for _, c := range []struct {
		name                        string
		o, back                     uint16
		packets                     int64 // the opener's
		syns, rsts                  uint8
		failed, completed, halfOpen bool
	}{
		{"SYN with data, no answer", synData, 0, 1, 1, 0, true, false, false},
		{"SYN with data sent three times", synData, 0, 3, 3, 0, true, false, false},
		{"SYN+FIN, answered by RST", engine.SeenSYN | engine.SeenFIN | engine.SeenSYNFIN, rst, 1, 1, 0, true, false, false},
		{"SYN with data, SYN-ACK back, then left", synData, synack, 1, 1, 0, false, false, true},
		{"SYN with data, SYN-ACK back, the scanner's RST", synData | rst, synack, 2, 1, 1, false, false, false},
		{"Fast Open: SYN with data, then an ACK", synData | ack, synack | data, 2, 1, 0, false, true, false},
		{"SYN, then data", synData, synack | data, 2, 1, 0, false, true, false},
		{"SYN, data, then RST", synData | rst, synack | data, 3, 1, 1, false, true, false},
		{"2,000 SYNs with data from one port, the count stopped at 255", synData, 0, 2000, 255, 0, true, false, false},
		{"a port pair reused 300 times", synData | ack, synack | data, 3000, 255, 0, false, true, false},
	} {
		b := newBuilder()
		f := b.flow(engine.ProtoTCP, "10.1.0.1", 2000, "10.0.0.1", 80, 0, c.packets, 1)
		b.seen(f, c.o, c.back)
		b.in.facts[f].Dir[0].SYNs, b.in.facts[f].Dir[0].RSTs = c.syns, c.rsts
		attempt, failed, completed, halfOpen := b.done().handshake(f)
		if !attempt || failed != c.failed || completed != c.completed || halfOpen != c.halfOpen {
			t.Errorf("%s: attempt %v failed %v completed %v half-open %v, want failed %v completed %v half-open %v",
				c.name, attempt, failed, completed, halfOpen, c.failed, c.completed, c.halfOpen)
		}
	}
}
