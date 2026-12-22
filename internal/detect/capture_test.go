package detect

import (
	"cmp"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// rawPacket is one packet of a capture a test writes: its time in nanoseconds since 1970 and its frame.
type rawPacket struct {
	at   int64
	data []byte
}

// ipv4 is an Ethernet frame holding l4 from src to dst with payload bytes of zeros.
func ipv4(src, dst string, l4 gopacket.SerializableLayer, payload int) []byte {
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	switch x := l4.(type) {
	case *layers.TCP:
		ip.Protocol = layers.IPProtocolTCP
		x.SetNetworkLayerForChecksum(ip)
	case *layers.UDP:
		ip.Protocol = layers.IPProtocolUDP
		x.SetNetworkLayerForChecksum(ip)
	case *layers.ICMPv4:
		ip.Protocol = layers.IPProtocolICMPv4
	}
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, l4, gopacket.Payload(make([]byte, payload))); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// openPackets writes ps to a pcapng, whose times are 64-bit, and indexes it.
func openPackets(t *testing.T, ps []rawPacket) *engine.Capture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "x.pcapng")
	fh, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	w, err := pcapgo.NewNgWriter(fh, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(0, p.at), CaptureLength: len(p.data), Length: len(p.data)}, p.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	c, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.Wait()
	return c
}

// Packets at 1970 and at the end of what 64-bit nanoseconds hold (the year 2262): detection still
// ends done, its spans in order (#67).
func TestTimesNearTheLimit(t *testing.T) {
	for _, before := range []int64{10e9, 1000} { // the messages end 10 s and 1 µs before the limit
		ps := []rawPacket{{0, ipv4("10.1.0.1", "10.0.0.1", &layers.UDP{SrcPort: 5000, DstPort: 6000}, 20)}}
		for i := range int64(200) {
			ps = append(ps, rawPacket{math.MaxInt64 - before - (199-i)*1e6, ipv4("10.1.0.1", "10.0.0.1", &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(11, 0)}, 20)})
		}
		c := openPackets(t, ps)
		if _, n := bucketsOf(c.Span()); n > maxBuckets {
			t.Fatalf("%d buckets: not running detection, which would ask for %d GB", n, 5*8*n>>30)
		}
		ch := make(chan struct{}, 1)
		Start(c, Config{}, signal(ch))
		if st := waitFinal(t, c, ch); st.Phase != engine.FindingsDone {
			t.Fatalf("%d ns before the limit: phase %d, err %v", before, st.Phase, st.Err)
		}
		list, _, _ := c.Findings()
		found := false
		for _, f := range list {
			found = found || f.Kind.String() == "icmp-msg.time-exceeded"
		}
		if !found {
			t.Errorf("%d ns before the limit: no icmp-msg.time-exceeded among %d findings", before, len(list))
		}
	}
}

// A window that would end past the limit ends at it, and none is empty (#67).
func TestSpanAtTheLimit(t *testing.T) {
	const limit = time.Duration(math.MaxInt64)
	for _, w := range []engine.Window{span(0, limit), span(limit, limit)} {
		if w.End <= w.Start {
			t.Errorf("empty window %d to %d", w.Start, w.End)
		}
	}
	c := newWinCounter(-limit, time.Minute, 1) // a first packet at the limit, an earlier one at 1970
	c.add(0, -limit)
	if w := c.window(c.st[0].peakAt); w.Start != -limit || w.End <= w.Start {
		t.Errorf("window %d to %d", w.Start, w.End)
	}
}

// kindsOf opens ps, runs detection with cfg and returns the findings by kind.
func kindsOf(t *testing.T, ps []rawPacket, cfg Config) (map[string][]engine.Finding, *engine.Capture) {
	t.Helper()
	c := openPackets(t, ps)
	out := map[string][]engine.Finding{}
	for _, f := range detectWith(t, c, cfg) {
		out[f.Kind.String()] = append(out[f.Kind.String()], f)
	}
	return out, c
}

const baseTime = int64(1767268800e9) // 2026-01-01T12:00:00Z

// A SYN flood is one whatever its SYNs carry, and connections refused at a SYN with data failed
// (#68).
func TestSYNsWithData(t *testing.T) {
	for _, payload := range []int{0, 120} {
		var ps []rawPacket
		for i := range 2000 { // 500 a second
			ps = append(ps, rawPacket{baseTime + int64(i)*2e6, ipv4(host("10.1", i), "10.0.0.1", &layers.TCP{SrcPort: layers.TCPPort(2000 + i), DstPort: 80, SYN: true, Seq: 1, Window: 512}, payload)})
		}
		got, _ := kindsOf(t, ps, Config{})
		if fs := got["conn.syn-flood"]; len(fs) != 1 || fs[0].Grade != engine.GradeHigh {
			t.Errorf("%d bytes a SYN: conn.syn-flood %+v, want one, high", payload, fs)
		}

		ps = nil
		for i := range int64(30) {
			at, port := baseTime+i*3e9, layers.TCPPort(2000+i)
			ps = append(ps, rawPacket{at, ipv4("10.1.0.1", "10.0.0.1", &layers.TCP{SrcPort: port, DstPort: 80, SYN: true, Seq: 1, Window: 512}, payload)},
				rawPacket{at + 1e6, ipv4("10.0.0.1", "10.1.0.1", &layers.TCP{SrcPort: 80, DstPort: port, RST: true, ACK: true, Ack: 2}, 0)})
		}
		got, _ = kindsOf(t, ps, Config{})
		if len(got["conn.failed"]) != 1 || len(got["conn.resets"]) != 0 {
			t.Errorf("%d bytes a refused SYN: %d conn.failed, %d conn.resets; want 1 and 0", payload, len(got["conn.failed"]), len(got["conn.resets"]))
		}
	}
}

// tcpAt is one TCP packet at `at` nanoseconds into the capture.
func tcpAt(at int64, src string, sport int, dst string, dport int, x layers.TCP, payload int) rawPacket {
	x.SrcPort, x.DstPort, x.Seq, x.Window = layers.TCPPort(sport), layers.TCPPort(dport), 1, 512
	return rawPacket{baseTime + at, ipv4(src, dst, &x, payload)}
}

// connection is an ordinary answered connection's first four packets.
func connection(at int64, src string, sport int, dst string, dport int) []rawPacket {
	return []rawPacket{tcpAt(at, src, sport, dst, dport, layers.TCP{SYN: true}, 0), tcpAt(at+1e6, dst, dport, src, sport, layers.TCP{SYN: true, ACK: true}, 0),
		tcpAt(at+2e6, src, sport, dst, dport, layers.TCP{ACK: true}, 100), tcpAt(at+3e6, dst, dport, src, sport, layers.TCP{ACK: true}, 100)}
}

// A sweep of hosts that aren't there, each SYN sent three times, doesn't make the capture
// one-directional nor grade itself down (#69).
func TestDeadHostsAreNotOneWay(t *testing.T) {
	var ps []rawPacket
	for i := range 250 {
		for k := range int64(3) {
			ps = append(ps, tcpAt(int64(i)*5e7+k*3e9, "10.1.0.1", 2000+i, host("10.0", i), 445, layers.TCP{SYN: true}, 0))
		}
	}
	for i := range 25 {
		ps = append(ps, connection(int64(i)*1e8, "10.1.0.9", 3000+i, "10.9.0.1", 443)...)
	}
	got, c := kindsOf(t, ps, Config{})
	for _, f := range got["context.one-way"] {
		t.Errorf("one-way: %s", Describe(f, c).Summary)
	}
	if fs := got["scan.sweep"]; len(fs) != 1 || fs[0].Grade != engine.GradeHigh {
		t.Errorf("scan.sweep %+v, want one, high", fs)
	}
}

// Two hosts scanning each other are one finding, and it names the one whose scan its numbers are
// (#95): B's 1,000 ports, though A's 20 came first.
func TestTwoWayScanNamesTheHeavierScanner(t *testing.T) {
	var ps []rawPacket
	for i := range 20 {
		ps = append(ps, tcpAt(int64(i)*1e8, "10.1.0.1", 40000, "10.0.0.1", 1+i, layers.TCP{SYN: true}, 0))
	}
	for i := range 1000 {
		ps = append(ps, tcpAt(100e9+int64(i)*1e7, "10.0.0.1", 41000, "10.1.0.1", 1+i, layers.TCP{SYN: true}, 0))
	}
	got, c := kindsOf(t, ps, Config{})
	fs := got["scan.port"]
	if len(fs) != 1 {
		t.Fatalf("%d scan.port findings, want 1", len(fs))
	}
	d := Describe(fs[0], c)
	if d.Subject != "10.0.0.1 → 10.1.0.1" || !strings.HasPrefix(d.Summary, "reached 1000 ports") {
		t.Errorf("%s %s", d.Subject, d.Summary)
	}
}

// Ordinary UDP from port 0 to port 0 is no fragment (#95).
func TestUDPPortZeroIsNoFragment(t *testing.T) {
	var ps []rawPacket
	for i := range int64(60) {
		ps = append(ps, rawPacket{baseTime + i*1e8, ipv4("10.1.0.1", "10.0.0.1", &layers.UDP{}, 10)})
	}
	got, c := kindsOf(t, ps, Config{})
	for _, f := range got["header.fragments"] {
		t.Errorf("header.fragments: %s", Describe(f, c).Summary)
	}
}

// Packets an address sends itself count once (#95): a 150-packet second is under the floor of 200,
// and a 300-packet one is the conversation's spike alone.
func TestSelfAddressedCountsOnce(t *testing.T) {
	for _, peak := range []int{150, 300} {
		var ps []rawPacket
		for s := range int64(100) {
			n := 5
			if s == 50 {
				n = peak
			}
			for k := range int64(n) {
				ps = append(ps, rawPacket{baseTime + s*1e9 + k*1e5, ipv4("127.0.0.1", "127.0.0.1", &layers.UDP{SrcPort: 5000, DstPort: 6000}, 20)})
			}
		}
		got, c := kindsOf(t, ps, Config{})
		for _, f := range got["spike.endpoint"] {
			t.Errorf("%d packets: spike.endpoint: %s", peak, Describe(f, c).Summary)
		}
		if n := len(got["spike.conversation"]); (n == 1) != (peak == 300) {
			t.Errorf("%d packets: %d spike.conversation", peak, n)
		}
	}
}

// A capture that saw only the server's side of 30 connections doesn't make the server a scanner of
// its client's ports (#95); it is still said to be one-way. A scan with bare SYN-ACKs is still found.
func TestServerSideOnlyIsNoScan(t *testing.T) {
	for _, scan := range []bool{false, true} {
		var ps []rawPacket
		for i := range 30 {
			at := int64(i) * 1e8
			ps = append(ps, tcpAt(at, "10.0.0.1", 443, "10.1.0.1", 40000+i, layers.TCP{SYN: true, ACK: true}, 0))
			if !scan {
				ps = append(ps, tcpAt(at+1e6, "10.0.0.1", 443, "10.1.0.1", 40000+i, layers.TCP{ACK: true}, 0),
					tcpAt(at+2e6, "10.0.0.1", 443, "10.1.0.1", 40000+i, layers.TCP{ACK: true, PSH: true}, 500))
			}
		}
		got, c := kindsOf(t, ps, Config{})
		if n := len(got["scan.port"]); (n == 1) != scan {
			t.Errorf("bare SYN-ACKs %v: %d scan.port findings", scan, n)
			for _, f := range got["scan.port"] {
				d := Describe(f, c)
				t.Log(d.Subject, d.Summary)
			}
		}
		if n := len(got["context.one-way"]); (n == 1) == scan {
			t.Errorf("bare SYN-ACKs %v: %d context.one-way findings", scan, n)
		}
	}
}

// A finding joined from several says how many (#95): its numbers are the heaviest one's.
func TestJoinedFindingSaysSo(t *testing.T) {
	var ps []rawPacket
	for p, n := range map[int]int{80: 40, 81: 30, 82: 30} { // one host, three services that refuse
		for i := range n {
			at := int64(p-80)*60e9 + int64(i)*1e9
			ps = append(ps, tcpAt(at, "10.1.0.1", 40000+i, "10.0.0.1", p, layers.TCP{SYN: true}, 0),
				tcpAt(at+1e6, "10.0.0.1", p, "10.1.0.1", 40000+i, layers.TCP{RST: true, ACK: true}, 0))
		}
	}
	slices.SortFunc(ps, func(a, b rawPacket) int { return cmp.Compare(a.at, b.at) })
	got, c := kindsOf(t, ps, Config{})
	fs := got["conn.failed"]
	if len(fs) != 1 {
		t.Fatalf("%d conn.failed findings, want 1", len(fs))
	}
	s := Describe(fs[0], c).Summary
	if !strings.HasPrefix(s, "40 of 40 connection attempts to port 80 failed") || !strings.HasSuffix(s, "; the heaviest of 3 such findings here") {
		t.Error(s)
	}
}

// The count survives joining more than once, as when a kind fills up while a pass runs (D291).
func TestJoinedCountAddsUp(t *testing.T) {
	f := func(weight int64) finding {
		return finding{kind: "conn.failed", subject: engine.Selection{Endpoints: []engine.EndpointID{1}}, weight: weight}
	}
	once := merge([]finding{f(1), f(3)})
	fs, _ := finish(append(once, f(2)))
	alone, _ := finish([]finding{f(1)})
	if len(fs) != 1 || !slices.Contains(fs[0].nums, num{nJoined, 3}) || len(alone[0].nums) != 0 {
		t.Errorf("joined %+v, alone %+v", fs, alone)
	}
}
