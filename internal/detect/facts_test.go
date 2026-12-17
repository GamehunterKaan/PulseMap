package detect

import (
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
