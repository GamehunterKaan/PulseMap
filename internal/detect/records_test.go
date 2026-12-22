package detect

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func TestRecordScan(t *testing.T) {
	b := newBuilder()
	s := time.Second
	end := 300 * s
	for i := range 18 { // background: 18 TCP conversations at 10 packets a second
		b.pkts(b.flow(engine.ProtoTCP, fmt.Sprintf("10.0.1.%d", i+1), 50000, "10.0.0.2", 443, 0, 1, 1), 0, end, 10)
	}
	udp := b.flow(engine.ProtoUDP, "10.0.1.50", 40000, "10.0.0.3", 53, 0, 1, 1)
	b.pkts(udp, 0, end, 10)
	b.pkts(udp, 150*s, 2*s, 400) // spike.protocol: UDP 40 × its usual second, the total about 3 ×
	icmp := b.flow(engine.ProtoICMP, "10.0.1.51", 0, "10.0.0.4", 0, 0, 1, 1)
	b.pkts(icmp, 0, end, 10)
	b.pkts(icmp, 250*s, 2*s, 40) // near miss: ICMP 5 ×

	ep := b.flow(engine.ProtoTCP, "10.99.9.1", 51000, "10.0.0.32", 80, 0, 1, 1)
	b.pkts(ep, 0, end, 10)
	b.pkts(ep, 50*s, 3*s, 3000) // spike.conversation, its endpoints' spikes folded into it (D208(3)); also spike.capture
	// spike.endpoint: 10.99.9.2 to 10 peers at once, 150 packets each (no conversation spike)
	for i := range 10 {
		f := b.flow(engine.ProtoTCP, "10.99.9.2", 52000+uint16(i), fmt.Sprintf("10.0.2.%d", i+1), 80, 0, 1, 1)
		b.pkts(f, 0, end, 1)
		b.pkts(f, 100*s, s, 150)
	}
	nm := b.flow(engine.ProtoTCP, "10.99.9.4", 51000, "10.0.0.33", 80, 0, 1, 1)
	b.pkts(nm, 0, end, 10)
	b.pkts(nm, 60*s, s, 140) // near miss: peaks at 150, under the 200 floor

	bc := b.flow(engine.ProtoUDP, "10.99.9.5", 51000, "255.255.255.255", 9, 0, 1, 0)
	b.pkts(bc, 0, end, 2)
	b.pkts(bc, 180*s, 3*s, 1000) // spike.broadcast
	md := b.flow(engine.ProtoUDP, "10.0.1.60", 5353, "224.0.0.251", 5353, 0, 1, 0)
	b.pkts(md, 0, end, 20) // near miss: steady mDNS

	in := b.scanReady()
	fs := detectAll(t, in)
	check(t, in, fs, "spike.endpoint", map[string]bool{"10.99.9.2": true, "10.99.9.1": false, "10.0.0.32": false, "10.99.9.4": false, "255.255.255.255": false})
	check(t, in, fs, "spike.conversation", map[string]bool{"10.99.9.1": true, "10.99.9.2": false, "10.99.9.4": false})
	check(t, in, fs, "spike.broadcast", map[string]bool{"255.255.255.255": true, "224.0.0.251": false})

	cap := ofKind(in, fs, "spike.capture")
	if len(cap) != 1 {
		t.Fatalf("spike.capture: %d findings", len(cap))
	}
	inSpan := func(f finding, at time.Duration) bool {
		for _, w := range f.spans {
			if w.Start <= at && at < w.End {
				return true
			}
		}
		return false
	}
	if !inSpan(cap[0], 51*s) || inSpan(cap[0], 150*s) {
		t.Errorf("spike.capture spans %v: want 50–53 s, not the UDP spike at 150 s", cap[0].spans)
	}
	var protos []engine.Proto
	for _, f := range ofKind(in, fs, "spike.protocol") {
		protos = append(protos, f.proto)
		if f.proto == engine.ProtoUDP && !inSpan(f, 150*s) {
			t.Errorf("UDP spike spans %v", f.spans)
		}
	}
	if !slicesContains(protos, engine.ProtoUDP) || slicesContains(protos, engine.ProtoICMP) {
		t.Errorf("spike.protocol for %v: want UDP, not ICMP", protos)
	}
	if f := ofKind(in, fs, "spike.endpoint", "10.99.9.1"); len(f) == 1 {
		if v, _ := numOf(f[0], nPeak); v != 3010 || len(f[0].members) != 1 {
			t.Errorf("endpoint spike peak %d with %d flows, want 3010 with 1", v, len(f[0].members))
		}
	}
	if len(ofKind(in, fs, "context.gap")) != 0 {
		t.Error("a gap in a capture without one")
	}
}

func slicesContains[T comparable](xs []T, x T) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func TestGaps(t *testing.T) {
	s := time.Second
	for _, c := range []struct {
		silence time.Duration
		want    bool
	}{{90 * s, true}, {20 * s, false}} {
		b := newBuilder()
		f := b.flow(engine.ProtoTCP, "10.0.1.1", 50000, "10.0.0.2", 443, 0, 1, 1)
		b.pkts(f, 0, 100*s, 5)
		b.pkts(f, 100*s+c.silence, 100*s, 5)
		in := b.scanReady()
		gaps := ofKind(in, detectAll(t, in), "context.gap")
		if (len(gaps) == 1) != c.want {
			t.Fatalf("silence of %v: %d gap findings, want any: %v", c.silence, len(gaps), c.want)
		}
		if c.want {
			if v, _ := numOf(gaps[0], nDuration); time.Duration(v) < c.silence {
				t.Errorf("gap of %v reported for a silence of %v", time.Duration(v), c.silence)
			}
		}
	}
}

// The buckets stay few and cover the span, however long it is: a sum past int64 once asked for 9
// billion of them (#67).
func TestBucketsOf(t *testing.T) {
	const limit = time.Duration(math.MaxInt64)
	for _, w := range []engine.Window{
		{Start: 0, End: 1}, {Start: 0, End: time.Second}, {Start: 0, End: time.Second + 1}, {Start: -time.Minute, End: time.Hour},
		{Start: 0, End: maxBuckets * time.Second}, {Start: 0, End: maxBuckets*time.Second + 1}, {Start: 0, End: 100 * 365 * 24 * time.Hour},
		{Start: 0, End: limit - 2*time.Millisecond}, {Start: 0, End: limit - 999}, {Start: 0, End: limit}, {Start: -limit / 2, End: limit / 2},
	} {
		width, n := bucketsOf(w)
		if n < 1 || n > maxBuckets || width < time.Second || int((w.End-1-w.Start)/width) != n-1 {
			t.Errorf("%d to %d: %d buckets of %v; want at most %d, the last holding the last packet", w.Start, w.End, n, width, maxBuckets)
		}
	}
}

// With conversation spikes switched off, an endpoint's spike made by one conversation is the
// endpoint's again, not lost (#70).
func TestSpikeFoldsOnlyIntoAKindSwitchedOn(t *testing.T) {
	b := newBuilder()
	f := b.flow(engine.ProtoUDP, "10.1.0.1", 5000, "10.0.0.1", 6000, 0, 1, 1)
	b.pkts(f, 0, 100*time.Second, 5)
	b.pkts(f, 50*time.Second, time.Second, 3000)
	in := b.scanReady()
	check(t, in, detectAll(t, in), "spike.endpoint", map[string]bool{"10.1.0.1": false, "10.0.0.1": false})
	fs, _ := detect(in, resolve(Config{Off: []string{"spike.conversation"}}))
	check(t, in, fs, "spike.conversation", map[string]bool{"10.1.0.1": false})
	check(t, in, fs, "spike.endpoint", map[string]bool{"10.1.0.1": true, "10.0.0.1": true})
}
