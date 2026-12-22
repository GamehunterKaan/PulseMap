package engine

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestTCPSeen(t *testing.T) {
	const (
		F, S, R, P, A, U = tcpFIN, tcpSYN, tcpRST, tcpPSH, tcpACK, tcpURG
	)
	for _, tc := range []struct {
		flags   uint8
		payload int
		want    uint16
	}{
		{S, 0, SeenSYN},
		{S | A, 0, SeenSYNACK},
		{A, 0, SeenACKOnly},
		{A | P, 10, SeenData},
		{F | A, 0, SeenFIN},
		{R, 0, SeenRST},
		{R | A, 0, SeenRST},
		{0, 0, SeenNull},
		{F | P | U, 0, SeenFIN | SeenXmas},
		{S | F, 0, SeenSYN | SeenFIN | SeenSYNFIN},
		{F, 0, SeenFIN | SeenFINNoACK},
		{F | P, 0, SeenFIN | SeenFINNoACK},
		{P, 0, SeenOddNoACK},
		{U, 0, SeenOddNoACK},
		{S | R, 0, SeenSYN | SeenRST},
		// ECE and CWR say nothing about the kind of packet (#94).
		{A | tcpECE, 0, SeenACKOnly},
		{A | tcpCWR, 0, SeenACKOnly},
		{tcpECE | tcpCWR, 0, SeenNull},
		{S | tcpECE | tcpCWR, 0, SeenSYN},
	} {
		if got := tcpSeen(tc.flags, tc.payload); got != tc.want {
			t.Errorf("flags %#x payload %d: %#x, want %#x", tc.flags, tc.payload, got, tc.want)
		}
		if got := tcpSeen(tc.flags, tc.payload); got&^seenTCPMask != 0 {
			t.Errorf("flags %#x: bits outside the TCP mask", tc.flags)
		}
	}
}

func TestICMPSeen(t *testing.T) {
	for _, tc := range []struct {
		v6        bool
		typ, code uint8
		want      uint16
	}{
		{false, 8, 0, SeenEchoRequest}, {true, 128, 0, SeenEchoRequest},
		{false, 0, 0, SeenEchoReply}, {true, 129, 0, SeenEchoReply},
		{false, 3, 3, SeenPortUnreachable}, {true, 1, 4, SeenPortUnreachable},
		{false, 3, 1, SeenUnreachable}, {true, 1, 0, SeenUnreachable},
		{false, 11, 0, SeenTimeExceeded}, {true, 3, 0, SeenTimeExceeded},
		{false, 5, 1, SeenRedirect}, {true, 137, 0, SeenRedirect},
		{false, 9, 0, SeenRouterAdvert}, {true, 134, 0, SeenRouterAdvert},
		{false, 10, 0, SeenRouterSolicit}, {true, 133, 0, SeenRouterSolicit},
		{true, 135, 0, SeenNeighborSolicit}, {true, 136, 0, SeenNeighborAdvert},
		{false, 12, 0, SeenParamProblem}, {true, 4, 0, SeenParamProblem},
		{false, 13, 0, SeenICMPOther}, {true, 135 + 100, 0, SeenICMPOther}, {false, 135, 0, SeenICMPOther},
	} {
		if got := icmpSeen(tc.v6, tc.typ, tc.code); got != tc.want {
			t.Errorf("v6 %v type %d code %d: %#x, want %#x", tc.v6, tc.typ, tc.code, got, tc.want)
		}
	}
}

// seg is a decoded TCP packet for observe.
func seg(seq, ack uint32, flags uint8, win uint16, payload int) decoded {
	return decoded{src: netip.MustParseAddr("192.0.2.1"), proto: ProtoTCP, ipProto: 6, ttl: 64,
		tcpFlags: flags, tcpHdr: 20, ipLen: 20 + payload, seq: seq, ack: ack, win: win}
}

// flowSim feeds observe packets as the indexer would, 1 ms apart unless told.
type flowSim struct {
	ff      FlowFacts
	st      flowState
	ts      int64
	repeats int
}

func (s *flowSim) send(dir int, d decoded) {
	s.sendAt(dir, d, time.Millisecond)
}

func (s *flowSim) sendAt(dir int, d decoded, gap time.Duration) {
	s.ts += int64(gap)
	if observe(&s.ff, &s.st, &d, dir, s.ts) {
		s.repeats++
	}
}

func TestHealth(t *testing.T) {
	const A, S, F, R, P = tcpACK, tcpSYN, tcpFIN, tcpRST, tcpPSH
	handshake := func(s *flowSim) {
		s.send(0, seg(100, 0, S, 65535, 0))
		s.send(1, seg(500, 101, S|A, 65535, 0))
		s.send(0, seg(101, 501, A, 65535, 0))
	}
	t.Run("clean", func(t *testing.T) {
		var s flowSim
		handshake(&s)
		s.send(0, seg(101, 501, A|P, 65535, 100))
		s.send(1, seg(501, 201, A, 65535, 0))
		s.send(0, seg(201, 501, F|A, 65535, 0))
		if s.ff.Health != [2]Health{} || s.repeats != 0 {
			t.Errorf("health %+v, repeats %d", s.ff.Health, s.repeats)
		}
		want := DirFacts{Seen: SeenSYN | SeenACKOnly | SeenData | SeenFIN, SYNs: 1, TTLMin: 64, TTLMax: 64}
		if s.ff.Dir[0] != want {
			t.Errorf("dir 0 %+v, want %+v", s.ff.Dir[0], want)
		}
	})
	t.Run("resent and out of order", func(t *testing.T) {
		var s flowSim
		handshake(&s)
		s.send(0, seg(101, 501, A, 65535, 100))
		s.send(0, seg(101, 501, A, 65535, 100)) // resent 1 ms later (also a repeat by D7's 10 ms rule)
		s.send(0, seg(301, 501, A, 65535, 100)) // 201–301 lost: this jumps ahead
		s.send(0, seg(201, 501, A, 65535, 100)) // the gap filled: out of order, counted with resent
		if got := s.ff.Health[0].Resent; got != 2 {
			t.Errorf("resent %d, want 2", got)
		}
	})
	t.Run("keep-alive isn't resent", func(t *testing.T) {
		var s flowSim
		handshake(&s)
		s.send(0, seg(100, 501, A, 65535, 1)) // seq = next - 1, one byte
		s.send(0, seg(100, 501, A, 65535, 0))
		if got := s.ff.Health[0].Resent; got != 0 {
			t.Errorf("resent %d, want 0", got)
		}
	})
	t.Run("sequence wrap", func(t *testing.T) {
		var s flowSim
		s.send(0, seg(1<<32-150, 0, S, 65535, 0))
		s.send(0, seg(1<<32-149, 0, A, 65535, 100))
		s.send(0, seg(1<<32-49, 0, A, 65535, 100)) // ends past 2^32
		s.send(0, seg(51, 0, A, 65535, 100))
		if got := s.ff.Health[0].Resent; got != 0 {
			t.Errorf("resent %d across the wrap, want 0", got)
		}
		s.send(0, seg(1<<32-49, 0, A, 65535, 100))
		if got := s.ff.Health[0].Resent; got != 1 {
			t.Errorf("resent %d after the wrap, want 1", got)
		}
	})
	t.Run("zero window", func(t *testing.T) {
		var s flowSim
		handshake(&s)
		s.send(1, seg(501, 101, A, 0, 0))
		s.send(1, seg(501, 101, R, 0, 0))
		s.send(1, seg(501, 101, F|A, 0, 0))
		if got := s.ff.Health[1].ZeroWindow; got != 1 {
			t.Errorf("zero windows %d, want 1", got)
		}
	})
	t.Run("duplicate ACKs", func(t *testing.T) {
		var s flowSim
		handshake(&s)
		s.send(0, seg(101, 501, A, 65535, 1000)) // A's data, 101–1101
		s.send(1, seg(501, 101, A, 65535, 0))    // dup 1: the SYN-ACK already acked 101 with this window (RFC 5681)
		s.send(1, seg(501, 101, A, 65535, 0))    // dup 2
		s.send(1, seg(501, 101, A, 65535, 0))    // dup 3
		s.send(1, seg(501, 101, A, 30000, 0))    // a window update, not a dup
		s.send(1, seg(501, 1101, A, 30000, 0))   // everything acked
		s.send(1, seg(501, 1101, A, 30000, 0))   // nothing unacked: not a dup
		if got := s.ff.Health[1].DupACK; got != 3 {
			t.Errorf("dup ACKs %d, want 3", got)
		}
	})
	t.Run("a reused tuple starts afresh", func(t *testing.T) {
		var s flowSim
		handshake(&s)
		s.send(0, seg(101, 501, A, 65535, 5000))
		s.send(0, seg(10, 0, S, 65535, 0)) // a new connection, lower ISN
		s.send(0, seg(11, 0, A, 65535, 100))
		if got := s.ff.Health[0].Resent; got != 0 {
			t.Errorf("resent %d, want 0", got)
		}
		if s.ff.Dir[0].SYNs != 2 {
			t.Errorf("SYNs %d, want 2", s.ff.Dir[0].SYNs)
		}
	})
	t.Run("a SYN sent again is resent", func(t *testing.T) {
		var s flowSim
		s.send(0, seg(100, 0, S, 65535, 0))
		s.sendAt(0, seg(100, 0, S, 65535, 0), 3*time.Second)
		s.sendAt(0, seg(100, 0, S, 65535, 0), 6*time.Second)
		s.send(1, seg(500, 101, S|A, 65535, 0))
		s.sendAt(1, seg(500, 101, S|A, 65535, 0), time.Second)
		s.send(0, seg(101, 501, A, 65535, 0))
		if got := [2]uint16{s.ff.Health[0].Resent, s.ff.Health[1].Resent}; got != [2]uint16{2, 1} {
			t.Errorf("resent %v, want [2 1]", got)
		}
	})
	t.Run("repeats", func(t *testing.T) {
		var s flowSim
		handshake(&s)
		s.send(0, seg(101, 501, A, 65535, 100))
		s.sendAt(0, seg(101, 501, A, 65535, 100), 20*time.Microsecond) // a mirrored copy
		s.sendAt(0, seg(201, 501, A, 65535, 100), time.Millisecond)
		s.sendAt(0, seg(201, 501, A, 65535, 100), 50*time.Millisecond) // a resend after a timeout
		s.sendAt(1, seg(501, 301, A, 65535, 10), time.Microsecond)
		s.sendAt(1, seg(501, 301, A, 65535, 10), time.Microsecond) // B's copy
		for range 3 {                                              // a burst of duplicate ACKs from a constant identification: no repeats
			s.sendAt(1, seg(511, 301, A, 65535, 0), time.Microsecond)
		}
		d := seg(301, 511, A, 65535, 100)
		d.ipID = 7
		s.sendAt(0, d, time.Millisecond)
		d.ipID = 8 // the same segment sent again by the host, not copied by the capture
		s.sendAt(0, d, time.Millisecond)
		if s.repeats != 2 {
			t.Errorf("repeats %d, want 2", s.repeats)
		}
	})
	t.Run("TTLs and RSTs", func(t *testing.T) {
		var s flowSim
		d := seg(1, 0, S, 65535, 0)
		d.ttl = 0
		s.send(0, d)
		d.ttl = 64
		s.send(0, d)
		r := seg(2, 0, R, 0, 0)
		r.ttl = 250
		s.send(0, r)
		r.ttl = 200
		s.send(0, r)
		want := DirFacts{Seen: SeenSYN | SeenRST, SYNs: 2, RSTs: 2, TTLMin: 0, TTLMax: 250, RSTTTLMin: 200, RSTTTLMax: 250}
		if s.ff.Dir[0] != want {
			t.Errorf("%+v, want %+v", s.ff.Dir[0], want)
		}
	})
	t.Run("saturating", func(t *testing.T) {
		var s flowSim
		for range 300 {
			s.send(0, seg(1, 0, S, 65535, 0))
		}
		for range 70000 {
			s.send(1, seg(1, 0, A, 0, 0))
		}
		if s.ff.Dir[0].SYNs != 255 || s.ff.Health[1].ZeroWindow != 65535 {
			t.Errorf("SYNs %d, zero windows %d", s.ff.Dir[0].SYNs, s.ff.Health[1].ZeroWindow)
		}
	})
	t.Run("fragments and ICMP", func(t *testing.T) {
		var s flowSim
		d := decoded{src: netip.MustParseAddr("192.0.2.1"), proto: ProtoTCP, ttl: 9, frag: true, laterFrag: true}
		s.send(0, d)
		if s.ff.Dir[0] != (DirFacts{Seen: SeenFragment | SeenLaterFragment, TTLMin: 9, TTLMax: 9}) || s.ff.Health[0] != (Health{}) {
			t.Errorf("later fragment: %+v %+v", s.ff.Dir[0], s.ff.Health[0])
		}
		var e flowSim
		ping := decoded{src: netip.MustParseAddr("::1"), proto: ProtoICMP, ttl: 1, icmpType: 128, hasICMP: true}
		e.send(0, ping)
		ping.hasICMP = false // too short to read
		e.send(0, ping)
		if e.ff.Dir[0].Seen != SeenEchoRequest {
			t.Errorf("icmp seen %#x", e.ff.Dir[0].Seen)
		}
	})
}

// tcpFrame is an Ethernet frame of a TCP packet from .a to .b.
func tcpFrame(a, b byte, sp, dp uint16, seq, ack uint32, flags uint8, payload int) []byte {
	l4 := tcpSeg(seq, ack, flags, 1000, payload)
	binary.BigEndian.PutUint16(l4[0:2], sp)
	binary.BigEndian.PutUint16(l4[2:4], dp)
	return v4(a, b, 6, l4)
}

// timed is a frame and its offset from the first.
type timed struct {
	at    time.Duration
	frame []byte
}

// pcapOf is an Ethernet pcap of the frames, with nanosecond times.
func pcapOf(t testing.TB, pkts ...timed) []byte {
	var buf bytes.Buffer
	w := pcapgo.NewWriterNanos(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, p := range pkts {
		ci := gopacket.CaptureInfo{Timestamp: t0.Add(p.at), CaptureLength: len(p.frame), Length: len(p.frame)}
		if err := w.WritePacket(ci, p.frame); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// TestHeaderByte: each packet's TCP flags or ICMP type and whether it was read (D196 §12.1);
// frames on one timestamp stay in frame order whatever their flags, across chunks too.
func TestHeaderByte(t *testing.T) {
	laterFrag := ipv4(6, make([]byte, 24))
	binary.BigEndian.PutUint16(laterFrag[6:8], 100)
	laterFrag[15], laterFrag[19] = 1, 2
	pkts := []timed{
		{0, tcpFrame(1, 2, 1000, 80, 1, 0, 0, 0)},                    // a NULL scan: flags 0, read
		{0, tcpFrame(1, 2, 1000, 80, 1, 0, tcpACK|tcpPSH, 10)},       // the same time as frame 1
		{1, v4(2, 1, 1, []byte{0, 0, 0, 0})},                         // an echo reply: type 0, read
		{2, v4(1, 2, 1, []byte{8})},                                  // an ICMP header cut short
		{3, eth(0x0800, laterFrag)},                                  // a later fragment
		{4, v4(1, 3, 17, ports(5353, 5353, 8))},                      // UDP
		{5, eth(0x86dd, ipv6(58, []byte{135, 0, 0, 0, 0, 0, 0, 0}))}, // a neighbour solicitation
	}
	type want struct {
		flags, typ uint8
		header     bool
	}
	wants := []want{{0, 0, true}, {tcpACK | tcpPSH, 0, true}, {0, 0, true}, {0, 0, false}, {0, 0, false}, {0, 0, false}, {0, 135, true}}
	c := openBytes(t, pcapOf(t, pkts...))
	var got []want
	c.Packets(c.Span(), func(p Packet) bool {
		if p.Frame != uint64(len(got)+1) {
			t.Errorf("packet %d is frame %d", len(got)+1, p.Frame)
		}
		got = append(got, want{p.TCPFlags, p.ICMPType, p.Header})
		return true
	})
	if !slices.Equal(got, wants) {
		t.Errorf("header bytes %v, want %v", got, wants)
	}

	// More frames than a chunk holds, all at one time: the later ones have smaller flags.
	n := chunkLen + chunkLen/4
	many := make([]timed, n)
	for i := range many {
		f := uint8(tcpACK | tcpPSH)
		if i >= chunkLen-chunkLen/8 {
			f = tcpSYN
		}
		many[i] = timed{0, tcpFrame(1, 2, 1000, 80, uint32(i), 0, f, 0)}
	}
	c = openBytes(t, pcapOf(t, many...))
	next := uint64(1)
	c.Packets(c.Span(), func(p Packet) bool {
		if p.Frame != next {
			t.Fatalf("frame %d where %d was due", p.Frame, next)
		}
		next++
		return true
	})
	if next != uint64(n+1) {
		t.Errorf("%d packets, want %d", next-1, n)
	}
}

// TestFlowFactsIndexed: the indexer keeps facts per flow and direction, Backwards and Repeats,
// and FlowTotals; meta round-trips them.
func TestFlowFactsIndexed(t *testing.T) {
	ms := time.Millisecond
	pkts := []timed{
		{0, tcpFrame(1, 2, 1000, 80, 100, 0, tcpSYN, 0)},
		{1 * ms, tcpFrame(2, 1, 80, 1000, 500, 101, tcpSYN|tcpACK, 0)},
		{2 * ms, tcpFrame(1, 2, 1000, 80, 101, 501, tcpACK, 0)},
		{3 * ms, tcpFrame(1, 2, 1000, 80, 101, 501, tcpACK|tcpPSH, 50)},
		{3*ms + 10*time.Microsecond, tcpFrame(1, 2, 1000, 80, 101, 501, tcpACK|tcpPSH, 50)}, // a repeat (and resent)
		{2500 * time.Microsecond, tcpFrame(2, 1, 80, 1000, 501, 151, tcpACK, 0)},            // backwards in time
		{5 * ms, v4(1, 3, 17, ports(5353, 5353, 8))},
	}
	c := openBytes(t, pcapOf(t, pkts...))
	s := c.Stats()
	if s.Backwards != 1 || s.Repeats != 1 || s.Capped != 0 {
		t.Errorf("stats %+v: want 1 backwards, 1 repeat", s)
	}
	facts := c.FlowFacts()
	totals, times := c.FlowTotals()
	if len(facts) != 2 || len(totals) != 2 || len(times) != 2 {
		t.Fatalf("%d facts, %d totals, %d times; want 2", len(facts), len(totals), len(times))
	}
	tcp := facts[0]
	if tcp.Dir[0].Seen != SeenSYN|SeenACKOnly|SeenData || tcp.Dir[1].Seen != SeenSYNACK|SeenACKOnly || tcp.Health[0].Resent != 1 {
		t.Errorf("tcp facts %+v", tcp)
	}
	if totals[0] != [2]Bucket{{4, int64(4*54 + 100)}, {2, 108}} || times[0] != (FlowTime{0, 3*ms + 10*time.Microsecond}) {
		t.Errorf("tcp totals %+v, times %+v", totals[0], times[0])
	}
	if facts[1].Dir[0].Seen != 0 || facts[1].Dir[0].TTLMin != 0 || facts[1].Health != [2]Health{} || facts[1].Dir[1] != (DirFacts{}) {
		t.Errorf("udp facts %+v", facts[1])
	}
	var key [32]byte
	c.x.mu.RLock()
	meta := writeMeta(c.x, key)
	c.x.mu.RUnlock()
	x, err := readMeta(meta, key, c.x.fileEnd)
	if err != nil {
		t.Fatal(err)
	}
	if x.stats != s || len(x.facts) != 2 || x.facts[0] != facts[0] || x.facts[1] != facts[1] {
		t.Errorf("reread: stats %+v facts %+v", x.stats, x.facts)
	}
}

// TestMetaRefusesBadFacts: facts a flow couldn't have, and Stats fields out of range, make the
// meta file damaged (D66).
func TestMetaRefusesBadFacts(t *testing.T) {
	c := openBytes(t, flowCapture(t)) // flow 0 tcp both ways, 1 udp one way, 2 icmp, 3 a fragment
	var key [32]byte
	c.x.mu.RLock()
	good := cloneIndex(c.x)
	c.x.mu.RUnlock()
	if _, err := readMeta(writeMeta(good, key), key, c.x.fileEnd); err != nil {
		t.Fatalf("good meta refused: %v", err)
	}
	for name, change := range map[string]func(x *index){
		"seen bit outside TCP's":      func(x *index) { x.facts[0].Dir[0].Seen |= 1 << 13 },
		"ICMP bit on UDP":             func(x *index) { x.facts[1].Dir[0].Seen |= SeenEchoRequest },
		"facts on a silent direction": func(x *index) { x.facts[1].Dir[1].TTLMax = 1 },
		"health on UDP":               func(x *index) { x.facts[1].Health[0].Resent = 1 },
		"SYNs without the bit":        func(x *index) { x.facts[0].Dir[0].SYNs = 1 },
		"RST bit without RSTs":        func(x *index) { x.facts[0].Dir[0].Seen |= SeenRST },
		"TTL min over max":            func(x *index) { x.facts[0].Dir[0].TTLMin = 200; x.facts[0].Dir[0].TTLMax = 100 },
		"more resent than packets":    func(x *index) { x.facts[0].Health[1].Resent = 2 },
		"backwards over IP":           func(x *index) { x.stats.Backwards = x.stats.IP + 1 },
		"negative repeats":            func(x *index) { x.stats.Repeats = -1 },
		"capped without untracked":    func(x *index) { x.stats.Capped = CappedFlows },
		"capped at, not capped":       func(x *index) { x.stats.CappedAt = 5 },
		"capped bits past 7":          func(x *index) { x.stats.Untracked, x.stats.NonIP, x.stats.Capped = 1, x.stats.NonIP-1, 8 },
	} {
		x := cloneIndex(good)
		change(x)
		if _, err := readMeta(writeMeta(x, key), key, c.x.fileEnd); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// cloneIndex copies what writeMeta reads, so a test can damage it.
func cloneIndex(x *index) *index {
	y := &index{start: x.start, span: x.span, stats: x.stats, total: x.total, fileEnd: x.fileEnd, finished: true,
		endpoints: x.endpoints, convs: x.convs, flows: x.flows, flowTotals: x.flowTotals, flowTimes: x.flowTimes, chunks: x.chunks}
	y.facts = append([]FlowFacts(nil), x.facts...)
	return y
}

// TestSegmentationOffloadIndexed: a sender's own capture holds segments whose IPv4 total length is
// 0. They are indexed like any other, with their data seen, whole or snapped (#64).
func TestSegmentationOffloadIndexed(t *testing.T) {
	big := tcpFrame(1, 2, 1000, 80, 1, 0, tcpACK|tcpPSH, 3000)
	binary.BigEndian.PutUint16(big[16:18], 0)
	ack := tcpFrame(2, 1, 80, 1000, 1, 3001, tcpACK, 0)
	snapped := newPcap(binary.LittleEndian, 0xa1b2c3d4, linkEthernet)
	snapped.record(1, 0, 54, uint32(len(big)), big[:54]) // the headers alone
	snapped.record(1, 1, uint32(len(ack)), uint32(len(ack)), ack)
	for name, b := range map[string][]byte{"whole": pcapOf(t, timed{0, big}, timed{1, ack}), "snapped": snapped.Bytes()} {
		c := openBytes(t, b)
		if s := c.Stats(); s.IP != 2 || s.MalformedTotal() != 0 {
			t.Errorf("%s: stats %+v, want 2 IP packets", name, s)
			continue
		}
		if f := c.FlowFacts(); len(f) != 1 || f[0].Dir[0].Seen != SeenData || f[0].Dir[1].Seen != SeenACKOnly {
			t.Errorf("%s: facts %+v, want one flow with data one way and an ACK back", name, f)
		}
	}
}
