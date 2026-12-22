package detect

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// typed records rate packets a second on f from its A during [from, from+d), each with this
// header byte (Header true) or none (header false), and sets the A side's Seen bits.
func (b *builder) typed(f engine.FlowID, from, d time.Duration, rate int, typ uint8, header bool, size uint32, seen uint16) {
	n := len(b.recs)
	b.pkts(f, from, d, rate)
	for i := n; i < len(b.recs); i++ {
		b.recs[i].Header, b.recs[i].Size = header, size
		if b.in.flows[f].Proto == engine.ProtoICMP {
			b.recs[i].ICMPType = typ
		} else {
			b.recs[i].TCPFlags = typ
		}
	}
	b.in.totals[f][0].Packets += int64(len(b.recs) - n)
	b.in.facts[f].Dir[0].Seen |= seen
}

func TestMessages(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	icmp := func(src, dst string) engine.FlowID { return b.flow(engine.ProtoICMP, src, 0, dst, 0, 0, 0, 0) }
	// icmp-msg.burst: 200 echo requests a second for 3 s; near miss 30 a second.
	b.typed(icmp("10.99.10.1", "10.0.0.34"), 10*time.Second, 3*time.Second, 200, 8, true, 98, engine.SeenEchoRequest)
	b.typed(icmp("10.99.10.2", "10.0.0.34"), 10*time.Second, 3*time.Second, 30, 8, true, 98, engine.SeenEchoRequest)
	// icmp-msg.unreachable: 500 in 5 s from a router to one host; near miss 20.
	b.typed(icmp("10.0.0.1", "10.0.1.5"), 50*time.Second, 5*time.Second, 100, 3, true, 70, engine.SeenUnreachable)
	b.typed(icmp("10.0.0.9", "10.0.1.9"), 50*time.Second, 5*time.Second, 4, 3, true, 70, engine.SeenUnreachable)
	// The same in IPv6 (type 1); type 3 there is time exceeded, not unreachable.
	b.typed(icmp("fe80::1", "fe80::5"), 80*time.Second, 5*time.Second, 30, 1, true, 70, engine.SeenUnreachable)
	b.typed(icmp("fe80::2", "fe80::6"), 80*time.Second, 5*time.Second, 30, 3, true, 70, engine.SeenTimeExceeded)
	// icmp-msg.time-exceeded: 300 in 10 s (a loop); near miss a traceroute, 10 routers once each.
	b.typed(icmp("10.0.0.3", "10.0.1.6"), 100*time.Second, 10*time.Second, 30, 11, true, 70, engine.SeenTimeExceeded)
	for i := range 10 {
		b.typed(icmp(host("10.40", i), "10.0.1.7"), 100*time.Second+time.Duration(i)*time.Second, time.Second, 1, 11, true, 70, engine.SeenTimeExceeded)
	}
	// icmp-msg.redirect: 20 from one source; near miss 2.
	b.typed(icmp("10.99.11.1", "10.0.1.8"), 150*time.Second, 20*time.Second, 1, 5, true, 70, engine.SeenRedirect)
	b.typed(icmp("10.99.11.2", "10.0.1.8"), 150*time.Second, 2*time.Second, 1, 5, true, 70, engine.SeenRedirect)
	// header.fragments: 200 later fragments of 24 B (58 on the wire); near miss 150 full-size ones.
	b.typed(b.flow(engine.ProtoTCP, "10.99.12.1", 0, "10.0.0.37", 0, 0, 0, 0), 200*time.Second, 2*time.Second, 100, 0, false, 58, engine.SeenFragment|engine.SeenLaterFragment)
	b.typed(b.flow(engine.ProtoUDP, "10.0.1.16", 0, "10.0.0.38", 0, 0, 0, 0), 200*time.Second, 3*time.Second, 50, 0, false, 1514, engine.SeenFragment|engine.SeenLaterFragment)
	// A TCP packet with its header read and no flags is a NULL probe, never a fragment.
	b.typed(b.flow(engine.ProtoTCP, "10.99.12.2", 40000, "10.0.0.37", 80, 0, 0, 0), 200*time.Second, 2*time.Second, 100, 0, true, 54, engine.SeenNull)
	in := b.scanReady()
	fs := detectAll(t, in)
	check(t, in, fs, "icmp-msg.burst", map[string]bool{"10.99.10.1": true, "10.99.10.2": false})
	check(t, in, fs, "icmp-msg.unreachable", map[string]bool{"10.0.0.1": true, "10.0.1.5": true, "10.0.0.9": false, "fe80::1": true, "fe80::2": false})
	check(t, in, fs, "icmp-msg.time-exceeded", map[string]bool{"10.0.0.3": true, "10.0.1.6": true, "10.0.1.7": false, "10.40.0.1": false, "fe80::2": true})
	check(t, in, fs, "icmp-msg.redirect", map[string]bool{"10.99.11.1": true, "10.99.11.2": false})
	check(t, in, fs, "header.fragments", map[string]bool{"10.99.12.1": true, "10.0.1.16": false, "10.99.12.2": false})
	for _, f := range ofKind(in, fs, "icmp-msg.unreachable", "10.0.0.1") {
		if v, _ := numOf(f, nCount); v != 500 || len(f.members) != 1 {
			t.Errorf("unreachable from 10.0.0.1: %d messages, %d flows; want 500 in 1", v, len(f.members))
		}
	}
	for _, f := range ofKind(in, fs, "header.fragments", "10.99.12.1") {
		if v, _ := numOf(f, nCount); v != 200 || len(f.members) != 1 {
			t.Errorf("fragments: %d, %d flows; want 200 in 1", v, len(f.members))
		}
	}
}

// The window counter sees a burst wherever it falls against its slices.
func TestWinCounter(t *testing.T) {
	for _, off := range []time.Duration{0, 250 * time.Millisecond, 999 * time.Millisecond, 1500 * time.Millisecond} {
		c := newWinCounter(0, 2*time.Second, 1)
		for i := range 100 {
			c.add(0, 10*time.Second+off+time.Duration(i)*20*time.Millisecond) // 100 in 2 s
		}
		if c.st[0].peak != 100 {
			t.Errorf("offset %v: peak %d, want 100", off, c.st[0].peak)
		}
		w := c.window(c.st[0].peakAt)
		if w.End-w.Start != 3*time.Second {
			t.Errorf("window %v", w)
		}
	}
}

func TestDescribeMessages(t *testing.T) {
	for _, c := range []struct {
		kind string
		nums []engine.Number
		want string
	}{
		{"icmp-msg.unreachable", []engine.Number{{Key: uint16(nCount), Value: 500}, {Key: uint16(nWindow), Value: int64(15 * time.Second)}, {Key: uint16(nSide), Value: 1}, {Key: uint16(nPeers), Value: 1}},
			"received 500 destination-unreachable messages within 15s, from 1 source"},
		{"header.fragments", []engine.Number{{Key: uint16(nCount), Value: 200}, {Key: uint16(nBytes), Value: 58}}, "sent 200 later fragments of 58 B on average"},
	} {
		k, _ := engine.KindByName(c.kind)
		d := describer{f: engine.Finding{Kind: k, Numbers: c.nums}}
		if got := d.summary(); got != c.want {
			t.Errorf("%s: %q, want %q", c.kind, got, c.want)
		}
	}
}

// A server sending fragmented UDP to 40 clients in a minute: the later fragments' flows have no
// ports and no answers, and are no sweep.
func TestFragmentFlowsAreNoScan(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	for i := range 40 {
		f := b.flow(engine.ProtoUDP, "10.0.0.60", 0, host("10.50", i), 0, 10*time.Second+time.Duration(i)*time.Second, 5, 0)
		b.seen(f, engine.SeenFragment|engine.SeenLaterFragment, 0)
	}
	in := b.done()
	fs := detectAll(t, in)
	for _, k := range []string{"scan.sweep", "scan.slow", "scan.udp", "outlier.fan-out"} {
		check(t, in, fs, k, map[string]bool{"10.0.0.60": false})
	}
}

// A capture spanning a century: the window counter's slices don't wrap.
func TestWinCounterFarAhead(t *testing.T) {
	c := newWinCounter(0, time.Second, 1)
	at := 100 * 365 * 24 * time.Hour
	for i := range 200 {
		c.add(0, at+time.Duration(i)*time.Millisecond)
	}
	w := c.window(c.st[0].peakAt)
	if c.st[0].peak != 200 || w.End <= w.Start || w.Start > at || w.End < at {
		t.Fatalf("peak %d in %v, want 200 around %v", c.st[0].peak, w, at)
	}
}

// A scan that fails partway finds nothing from the record scan, and the rest of the pass goes on.
func TestRecordScanFails(t *testing.T) {
	b := newBuilder()
	background(b, 500*time.Second)
	f := b.flow(engine.ProtoTCP, "10.0.1.1", 50000, "10.0.0.2", 80, 0, 0, 0)
	b.pkts(f, 0, time.Second, 10)
	b.pkts(f, 200*time.Second, time.Second, 10) // a 199 s gap
	in := b.scanReady()
	in.scan = func(ctx context.Context, fn func([]engine.Packet) bool) error {
		fn(b.recs[:5])
		return errors.New("damaged block")
	}
	fs := detectAll(t, in)
	if len(ofKind(in, fs, "context.gap")) != 0 {
		t.Error("a gap found from a failed scan")
	}
}

// Thousands of endpoints over a threshold: only the heaviest become findings, before add.
func TestManyRedirectSources(t *testing.T) {
	b := newBuilder()
	for i := range 3000 {
		f := b.flow(engine.ProtoICMP, host("10.60", i), 0, "10.0.0.1", 0, 0, 0, 0)
		b.typed(f, time.Duration(i)*time.Millisecond, time.Second, 5+i%7, 5, true, 70, engine.SeenRedirect)
	}
	in := b.scanReady()
	fs, om := detect(in, resolve(Config{}))
	got := ofKind(in, fs, "icmp-msg.redirect")
	if len(got) != maxPerKind || om["icmp-msg.redirect"] != 3000-maxPerKind {
		t.Fatalf("kept %d, omitted %d; want %d and %d", len(got), om["icmp-msg.redirect"], maxPerKind, 3000-maxPerKind)
	}
	for _, f := range got {
		if f.weight < 9 { // 5–11 redirects, about 428 sources each: the heaviest 1,000 are 9 and up
			t.Fatalf("kept a source with %d redirects over heavier ones", f.weight)
		}
	}
}

// A fixed threshold's reason is the kind's own (#95): too few endpoints for fan-out, too short
// an activity for one endpoint's spike.
func TestDescribeFallback(t *testing.T) {
	for kind, want := range map[string]string{
		"outlier.fan-out": "too few endpoints for a relative threshold", "spike.endpoint": "active too briefly for a relative threshold",
		"spike.conversation": "active too briefly for a relative threshold", "spike.broadcast": "active too briefly for a relative threshold",
	} {
		k, _ := engine.KindByName(kind)
		d := describer{f: engine.Finding{Kind: k, Numbers: []engine.Number{{Key: uint16(nFallback), Value: 1}}}}
		if got := d.summary(); !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q in it", kind, got, want)
		}
	}
}

// A kind switched off counts nothing as omitted (#95).
func TestKindOffOmitsNothing(t *testing.T) {
	b := newBuilder()
	for i := range maxPerKind + 200 {
		f := b.flow(engine.ProtoICMP, host("10.60", i), 0, "10.0.0.1", 0, 0, 0, 0)
		b.typed(f, time.Duration(i)*time.Millisecond, time.Second, 6, 5, true, 70, engine.SeenRedirect)
	}
	_, om := detect(b.scanReady(), resolve(Config{Off: []string{"icmp-msg.redirect"}}))
	if n := om["icmp-msg.redirect"]; n != 0 {
		t.Errorf("%d redirects omitted with the kind off", n)
	}
}
