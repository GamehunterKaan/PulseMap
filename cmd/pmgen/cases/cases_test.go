package cases

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// open writes c to a pcap and indexes it.
func open(t *testing.T, c *Capture) *engine.Capture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "case.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	bw := bufio.NewWriter(f)
	w := pcapgo.NewWriterNanos(bw)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(w); err != nil {
		t.Fatal(err)
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	cp, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cp.Close() })
	cp.Wait()
	return cp
}

// flowsOf returns the flows from src to dst (either side's address may be invalid: any), with
// their facts as seen from src.
type sided struct {
	engine.Flow
	out, back engine.DirFacts
	health    [2]engine.Health
}

func flowsOf(cp *engine.Capture, src, dst netip.Addr) []sided {
	eps, facts := cp.Endpoints(), cp.FlowFacts()
	var out []sided
	for _, fl := range cp.Flows() {
		a, b := eps[fl.A].Addr, eps[fl.B].Addr
		ff := facts[fl.ID]
		switch {
		case a == src && (!dst.IsValid() || b == dst):
			out = append(out, sided{fl, ff.Dir[0], ff.Dir[1], ff.Health})
		case b == src && (!dst.IsValid() || a == dst):
			out = append(out, sided{fl, ff.Dir[1], ff.Dir[0], [2]engine.Health{ff.Health[1], ff.Health[0]}})
		}
	}
	return out
}

func TestDeterministic(t *testing.T) {
	for _, fam := range Families() {
		a, _ := Generate(fam, 1)
		b, _ := Generate(fam, 1)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: two runs differ", fam)
		}
	}
}

// TestBackgroundClean: the background gives no finding's raw material: no repeats or backwards
// timestamps, no resent segments, zero windows or duplicate ACKs, every connection opened and
// closed, every lookup answered; and the capture starts with an IP packet.
func TestBackgroundClean(t *testing.T) {
	b := newBuilder(1)
	b.background(10*time.Minute, 60, 2)
	c := b.finish()
	cp := open(t, c)
	st := cp.Stats()
	if st.Repeats != 0 || st.Backwards != 0 || st.NonIP != 0 || st.MalformedTotal() != 0 {
		t.Fatalf("stats %+v", st)
	}
	if !cp.Start().Equal(Epoch) {
		t.Errorf("start %v, want the first packet's", cp.Start())
	}
	facts := cp.FlowFacts()
	for _, fl := range cp.Flows() {
		ff := facts[fl.ID]
		if ff.Health != [2]engine.Health{} {
			t.Fatalf("flow %d: health %+v", fl.ID, ff.Health)
		}
		seen := ff.Dir[0].Seen | ff.Dir[1].Seen
		switch fl.IPProto {
		case 6:
			if ff.Dir[0].Seen&engine.SeenSYN == 0 || ff.Dir[1].Seen&engine.SeenSYNACK == 0 || ff.Dir[0].Seen&engine.SeenFIN == 0 ||
				ff.Dir[1].Seen&engine.SeenFIN == 0 || seen&engine.SeenRST != 0 {
				t.Fatalf("flow %d: TCP seen %#x / %#x", fl.ID, ff.Dir[0].Seen, ff.Dir[1].Seen)
			}
		case 17:
			if fl.Proto == engine.ProtoUDP && (ff.Dir[0].TTLMax == 0 || ff.Dir[1].TTLMax == 0) {
				t.Fatalf("flow %d: a lookup unanswered", fl.ID)
			}
		default:
			t.Fatalf("flow %d: protocol %d", fl.ID, fl.IPProto)
		}
	}
}

// TestScanShape: the scan family's actors as the engine indexes them.
func TestScanShape(t *testing.T) {
	c, _ := Generate("scan", 1)
	cp := open(t, c)
	if st := cp.Stats(); st.Repeats != 0 || st.Backwards != 0 {
		t.Fatalf("stats %+v", st)
	}
	count := func(fs []sided, ok func(s sided) bool) (n int) {
		for _, s := range fs {
			if ok(s) {
				n++
			}
		}
		return n
	}
	rstBack := func(s sided) bool { return s.back.Seen&engine.SeenRST != 0 && s.back.Seen&engine.SeenSYNACK == 0 }
	synAckBack := func(s sided) bool { return s.back.Seen&engine.SeenSYNACK != 0 }
	silent := func(s sided) bool { return s.back.Seen == 0 && s.back.TTLMax == 0 }
	for _, tc := range []struct {
		name                 string
		src, dst             string
		flows, rst, ack, sil int
	}{
		{"scan.port", "10.99.1.1", "10.0.0.10", 100, 90, 5, 5},
		{"scan.port near miss", "10.99.1.2", "10.0.0.11", 14, 12, 1, 1},
		{"scan.sweep", "10.99.2.1", "", 80, 5, 5, 70},
		{"scan.sweep near miss", "10.99.2.2", "", 20, 2, 1, 17},
		{"scan.slow", "10.99.3.1", "10.0.0.12", 30, 30, 0, 0},
		{"scan.slow near miss", "10.99.3.2", "10.0.0.12", 12, 12, 0, 0},
		{"scan.odd-flags", "10.99.4.1", "10.0.0.13", 30, 30, 0, 0},
	} {
		var dst netip.Addr
		if tc.dst != "" {
			dst = netip.MustParseAddr(tc.dst)
		}
		fs := flowsOf(cp, netip.MustParseAddr(tc.src), dst)
		if len(fs) != tc.flows || count(fs, rstBack) != tc.rst || count(fs, synAckBack) != tc.ack || count(fs, silent) != tc.sil {
			t.Errorf("%s: %d flows, %d refused, %d accepted, %d silent", tc.name, len(fs), count(fs, rstBack), count(fs, synAckBack), count(fs, silent))
		}
	}
	odd := flowsOf(cp, netip.MustParseAddr("10.99.4.1"), netip.Addr{})
	for _, bit := range []uint16{engine.SeenNull, engine.SeenFINNoACK, engine.SeenXmas} {
		if n := count(odd, func(s sided) bool { return s.out.Seen&bit != 0 }); n != 10 {
			t.Errorf("odd flags %#x: %d flows", bit, n)
		}
	}
	mid := flowsOf(cp, client(0), webServers[0])
	if count(mid, func(s sided) bool { return s.APort == 40100 || s.BPort == 40100 }) != 1 ||
		count(mid, func(s sided) bool {
			return (s.APort == 40100 || s.BPort == 40100) && (s.out.Seen|s.back.Seen)&engine.SeenSYN == 0
		}) != 1 {
		t.Error("the mid-flow connection has a SYN or is missing")
	}
	pings := flowsOf(cp, netip.MustParseAddr("10.99.2.3"), netip.Addr{})
	if len(pings) != 64 || count(pings, func(s sided) bool { return s.back.TTLMax != 0 }) != 20 {
		t.Errorf("ping sweep: %d hosts, %d replying", len(pings), count(pings, func(s sided) bool { return s.back.TTLMax != 0 }))
	}
	udp := flowsOf(cp, netip.MustParseAddr("10.99.5.1"), netip.MustParseAddr("10.0.0.14"))
	if n := count(udp, func(s sided) bool { return s.IPProto == 17 }); n != 50 {
		t.Errorf("UDP scan: %d ports", n)
	}
}

// TestManifests: every expected finding names a kind, addresses and a time inside the capture.
func TestManifests(t *testing.T) {
	for _, fam := range Families() {
		c, _ := Generate(fam, 1)
		end := c.Packets[len(c.Packets)-1].At
		for _, e := range append(append([]Expect{}, c.Findings...), c.NotFindings...) {
			if _, ok := engine.KindByName(e.Kind); !ok {
				t.Errorf("%s: kind %q", fam, e.Kind)
			}
			for _, a := range append(append([]string{}, e.Subject.Endpoints...), e.Subject.Addresses...) {
				if _, err := netip.ParseAddr(a); err != nil {
					t.Errorf("%s %s: address %q", fam, e.Kind, a)
				}
			}
			if e.From != "" {
				from, err1 := time.ParseDuration(e.From)
				to, err2 := time.ParseDuration(e.To)
				if err1 != nil || err2 != nil || from > to || to > end {
					t.Errorf("%s %s: %s–%s in a %v capture", fam, e.Kind, e.From, e.To, end)
				}
			}
		}
		if len(c.Findings) == 0 || len(c.NotFindings) == 0 {
			t.Errorf("%s: no cases", fam)
		}
	}
}
