package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// One source probing ports or hosts: answered is how many of n probes get packets back.
func probePorts(b *builder, p engine.Proto, src, dst string, n, answered int, every time.Duration, at time.Duration) {
	for i := range n {
		back := int64(0)
		if i < answered {
			back = 1
		}
		b.flow(p, src, 40000, dst, uint16(1+i), at+time.Duration(i)*every, 1, back)
	}
}

func probeHosts(b *builder, src string, port uint16, n, answered int, every time.Duration, at time.Duration) {
	for i := range n {
		back := int64(0)
		if i < answered {
			back = 1
		}
		b.flow(engine.ProtoTCP, src, 40001, fmt.Sprintf("10.0.%d.%d", 2+i/200, 1+i%200), port, at+time.Duration(i)*every, 1, back)
	}
}

func TestScans(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	probePorts(b, engine.ProtoTCP, "10.99.1.1", "10.0.0.10", 100, 5, 50*time.Millisecond, 10*time.Second) // scan.port
	probePorts(b, engine.ProtoTCP, "10.99.1.2", "10.0.0.11", 14, 0, 350*time.Millisecond, 10*time.Second) // near miss
	probePorts(b, engine.ProtoUDP, "10.99.5.1", "10.0.0.14", 50, 5, 100*time.Millisecond, 20*time.Second) // scan.udp
	probePorts(b, engine.ProtoUDP, "10.99.5.2", "10.0.0.14", 10, 0, 100*time.Millisecond, 20*time.Second) // near miss
	probeHosts(b, "10.99.2.1", 445, 80, 10, 125*time.Millisecond, 30*time.Second)                         // scan.sweep
	probeHosts(b, "10.99.2.2", 445, 20, 0, 500*time.Millisecond, 30*time.Second)                          // near miss
	probePorts(b, engine.ProtoTCP, "10.99.3.1", "10.0.0.12", 30, 0, 15*time.Second, 5*time.Second)        // scan.slow, vertical
	probePorts(b, engine.ProtoTCP, "10.99.3.2", "10.0.0.12", 12, 0, 15*time.Second, 5*time.Second)        // near miss
	probeHosts(b, "10.99.3.3", 22, 40, 0, 12*time.Second, 2*time.Second)                                  // scan.slow, horizontal
	in := b.done()
	fs := detectAll(t, in)

	cases := []struct {
		kind, addr string
		want       bool
		key        nkey
		value      int64
	}{
		{"scan.port", "10.99.1.1", true, nPorts, 100},
		{"scan.port", "10.99.1.2", false, 0, 0},
		{"scan.udp", "10.99.5.1", true, nPorts, 50},
		{"scan.udp", "10.99.5.2", false, 0, 0},
		{"scan.sweep", "10.99.2.1", true, nHosts, 80},
		{"scan.sweep", "10.99.2.2", false, 0, 0},
		{"scan.slow", "10.99.3.1", true, nTotalPorts, 30},
		{"scan.slow", "10.99.3.2", false, 0, 0},
		{"scan.port", "10.99.3.1", false, 0, 0}, // never 20 ports within 60 s
		{"scan.slow", "10.99.3.3", true, nTotalHosts, 40},
		{"scan.sweep", "10.99.3.3", false, 0, 0},
	}
	for _, c := range cases {
		got := ofKind(in, fs, c.kind, c.addr)
		if (len(got) > 0) != c.want {
			t.Errorf("%s from %s: %d findings, want any: %v", c.kind, c.addr, len(got), c.want)
			continue
		}
		if c.want && c.key != 0 {
			if v, _ := numOf(got[0], c.key); v != c.value {
				t.Errorf("%s from %s: number %d is %d, want %d", c.kind, c.addr, c.key, v, c.value)
			}
		}
	}
	for _, f := range fs {
		if len(ofKind(in, []finding{f}, f.kind, "10.99.1.1", "10.99.5.1", "10.99.2.1", "10.99.3.1", "10.99.3.3")) == 0 && f.grade > low {
			t.Errorf("a %s finding graded %d on the background: %+v", f.kind, f.grade, f)
		}
	}
	port := ofKind(in, fs, "scan.port", "10.99.1.1")[0]
	if len(port.members) != 100 || len(port.spans) != 1 || port.grade != high {
		t.Errorf("scan.port: %d flows, %d spans, grade %d; want 100, 1, high", len(port.members), len(port.spans), port.grade)
	}
	if v, _ := numOf(port, nUnanswered); v != 950_000 {
		t.Errorf("scan.port unanswered %d ppm, want 950000", v)
	}
}

func TestScansOff(t *testing.T) {
	b := newBuilder()
	probePorts(b, engine.ProtoTCP, "10.99.1.1", "10.0.0.10", 100, 0, 50*time.Millisecond, 0)
	fs, _ := detect(b.done(), resolve(Config{Off: []string{"scan.port"}}))
	if len(ofKind(b.in, fs, "scan.port")) != 0 {
		t.Fatal("scan.port switched off still found")
	}
	fs, _ = detect(b.done(), resolve(Config{Thresholds: map[string]map[string]float64{"scan.port": {"ports": 101}}}))
	if len(ofKind(b.in, fs, "scan.port")) != 0 {
		t.Fatal("scan.port found with its threshold above the ports reached")
	}
}
