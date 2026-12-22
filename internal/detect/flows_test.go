package detect

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func TestFlowTableDetectors(t *testing.T) {
	b := newBuilder()
	background(b, 720*time.Second)
	s := time.Second

	for i := range 200 { // conn.repeated
		b.flow(engine.ProtoTCP, "10.99.7.1", uint16(30000+i), "10.0.0.27", 22, 10*s+time.Duration(i)*s/2, 5, 5)
	}
	for i := range 30 { // near miss
		b.flow(engine.ProtoTCP, "10.99.7.2", uint16(30000+i), "10.0.0.27", 22, 10*s+time.Duration(i)*s, 5, 5)
	}
	for i := range 150 { // outlier.fan-out
		b.flow(engine.ProtoTCP, "10.99.8.1", 31000, fmt.Sprintf("10.0.3.%d", i+1), 443, 20*s, 3, 3)
	}
	for i := range 25 { // near miss
		b.flow(engine.ProtoTCP, "10.99.8.2", 31000, fmt.Sprintf("10.0.4.%d", i+1), 443, 20*s, 3, 3)
	}
	for i := range 150 { // outlier.fan-in
		b.flow(engine.ProtoTCP, fmt.Sprintf("10.0.5.%d", i+1), 32000, "10.0.0.30", 8443, 30*s, 3, 3)
	}
	for i := range 25 { // near miss
		b.flow(engine.ProtoTCP, fmt.Sprintf("10.0.6.%d", i+1), 32000, "10.0.0.31", 8443, 30*s, 3, 3)
	}
	jitter := []int{0, 15, -12, 18, -17, 9, -14, 16, -5, 11}
	for i := range 10 { // beacon.connection, every 60 s ± 1 s; the near miss ± 18 s
		b.flow(engine.ProtoTCP, "10.0.1.7", uint16(33000+i), "203.0.113.50", 443, time.Duration(60*i+i%2)*s, 4, 4)
		b.flow(engine.ProtoTCP, "10.0.1.70", uint16(33000+i), "203.0.113.51", 443, time.Duration(60*i+jitter[i]+20)*s, 4, 4)
		b.flow(engine.ProtoUDP, "10.0.1.71", uint16(33000+i), "239.255.255.250", 1900, time.Duration(60*i)*s, 4, 0) // SSDP: no beacon (D208(1))
	}
	ll := b.flow(engine.ProtoTCP, "10.0.1.8", 34000, "10.0.0.35", 22, 0, 100, 100)    // pattern.long-lived
	half := b.flow(engine.ProtoTCP, "10.0.1.80", 34000, "10.0.0.35", 22, 0, 100, 100) // near miss
	b.times(half, 1*s, 360*s)
	for i := range 50 { // pattern.amplification: replies only, 25 kB from each of 50 sources
		f := b.flow(engine.ProtoUDP, fmt.Sprintf("198.18.1.%d", i+1), 123, "10.0.1.9", 40000, 40*s, 20, 0)
		b.bytes(f, 25_000, 0)
	}
	nm := b.flow(engine.ProtoUDP, "10.0.1.10", 41000, "10.0.0.2", 53, 40*s, 100, 100) // near miss: 3 × the bytes back
	b.bytes(nm, 6_000, 18_000)
	dv := b.flow(engine.ProtoUDP, "10.0.1.11", 42000, "10.0.0.2", 53, 50*s, 5000, 5000) // pattern.dns-volume
	b.bytes(dv, 5000*250, 5000*300)
	b.flow(engine.ProtoUDP, "10.0.1.12", 42000, "10.0.0.2", 53, 50*s, 300, 300)         // near miss
	md := b.flow(engine.ProtoUDP, "10.0.1.14", 5353, "224.0.0.251", 5353, 50*s, 300, 0) // near miss: mDNS (D209(3))
	b.bytes(md, 300*250, 0)
	up := b.flow(engine.ProtoTCP, "10.0.1.13", 43000, "203.0.113.60", 443, 60*s, 40000, 5000) // pattern.asymmetric
	b.bytes(up, 50_000_000, 200_000)
	even := b.flow(engine.ProtoTCP, "10.0.1.130", 43000, "203.0.113.61", 443, 60*s, 2000, 1000) // near miss
	b.bytes(even, 1_500_000, 500_000)
	b.flow(engine.ProtoTCP, "127.0.0.1", 44000, "10.0.0.36", 80, 70*s, 3, 0) // header.odd-address
	b.flow(engine.ProtoUDP, "224.0.0.5", 44000, "10.0.0.37", 80, 70*s, 3, 0)
	b.flow(engine.ProtoUDP, "10.0.1.14", 44000, "10.0.1.14", 80, 70*s, 3, 0)
	b.flow(engine.ProtoUDP, "0.0.0.0", 68, "255.255.255.255", 67, 70*s, 1, 0)             // near miss: DHCP discover
	b.ipProto(b.flow(engine.ProtoUDP, "10.0.1.15", 0, "198.18.2.7", 0, 80*s, 10, 10), 4)  // header.ip-proto: IP in IP
	b.ipProto(b.flow(engine.ProtoUDP, "10.0.1.16", 0, "224.0.0.22", 0, 80*s, 2, 0), 2)    // near miss: IGMP
	b.ipProto(b.flow(engine.ProtoUDP, "10.0.1.17", 0, "198.18.2.8", 0, 80*s, 10, 10), 47) // near miss: GRE (D184(2))
	b.times(ll, 1*s, b.in.span.End-s)                                                     // the whole capture, whatever the background's length
	in := b.done()
	fs := detectAll(t, in)

	check(t, in, fs, "conn.repeated", map[string]bool{"10.99.7.1": true, "10.99.7.2": false})
	check(t, in, fs, "outlier.fan-out", map[string]bool{"10.99.8.1": true, "10.99.8.2": false})
	check(t, in, fs, "outlier.fan-in", map[string]bool{"10.0.0.30": true, "10.0.0.31": false})
	check(t, in, fs, "beacon.connection", map[string]bool{"10.0.1.7": true, "10.0.1.70": false, "10.0.1.71": false})
	check(t, in, fs, "pattern.long-lived", map[string]bool{"10.0.1.8": false, "10.0.1.80": false}) // a 12-minute capture: under an hour (TestLongLived)
	check(t, in, fs, "pattern.amplification", map[string]bool{"10.0.1.9": true, "10.0.1.10": false})
	check(t, in, fs, "pattern.dns-volume", map[string]bool{"10.0.1.11": true, "10.0.1.12": false, "10.0.1.14": false})
	check(t, in, fs, "pattern.asymmetric", map[string]bool{"10.0.1.13": true, "10.0.1.130": false})
	check(t, in, fs, "header.odd-address", map[string]bool{"127.0.0.1": true, "224.0.0.5": true, "10.0.1.14": true,
		"0.0.0.0": false, "255.255.255.255": false})
	check(t, in, fs, "header.ip-proto", map[string]bool{"10.0.1.15": true, "10.0.1.16": false, "10.0.1.17": false})
	if n := len(ofKind(in, fs, "pattern.dhcp-servers")) + len(ofKind(in, fs, "context.one-way")) + len(ofKind(in, fs, "context.table-full")); n != 0 {
		t.Errorf("%d capture-wide findings on a capture that has none", n)
	}

	if f := ofKind(in, fs, "beacon.connection", "10.0.1.7"); len(f) == 1 {
		if v, _ := numOf(f[0], nInterval); time.Duration(v) != 60*s && time.Duration(v) != 61*s && time.Duration(v) != 59*s {
			t.Errorf("beacon interval %v, want about 60 s", time.Duration(v))
		}
	}
	if f := ofKind(in, fs, "pattern.amplification", "10.0.1.9"); len(f) == 1 {
		if v, _ := numOf(f[0], nSources); v != 50 {
			t.Errorf("amplification from %d sources, want 50", v)
		}
	}
	for _, f := range ofKind(in, fs, "outlier.fan-in") {
		if f.grade != low {
			t.Errorf("fan-in graded %d, want low", f.grade)
		}
	}
	if f := ofKind(in, fs, "outlier.fan-out", "10.99.8.1"); len(f) == 1 && f[0].grade == low {
		t.Error("fan-out of an endpoint in few conversations graded low")
	}
}

// The capture's own host (in nearly every conversation) fanning out is said and graded low,
// not skipped (D209(1)).
func TestFanOfTheCapturesOwnHost(t *testing.T) {
	b := newBuilder()
	for i := range 300 {
		b.flow(engine.ProtoTCP, "10.0.1.105", uint16(40000+i), host("203.0", i), 443, time.Duration(i)*time.Second, 10, 10)
	}
	for i := range 20 { // a few conversations without it: it is in 300 of 320
		b.flow(engine.ProtoUDP, host("10.2", i), 5000, "10.0.2.250", 9, 0, 1, 1)
	}
	in := b.done()
	fs := detectAll(t, in)
	got := ofKind(in, fs, "outlier.fan-out", "10.0.1.105")
	if len(got) != 1 {
		t.Fatalf("%d fan-out findings for the capture's own host, want 1", len(got))
	}
	if share, ok := numOf(got[0], nOwnHost); got[0].grade != low || !ok || share != 937_500 {
		t.Errorf("grade %d, own-host share %d (%v); want low and 93.75 %%", got[0].grade, share, ok)
	}
}

func TestCaptureWideDetectors(t *testing.T) {
	b := newBuilder() // two DHCP servers; one direction only, with a scan in it
	b.flow(engine.ProtoUDP, "10.0.0.1", 67, "255.255.255.255", 68, 0, 2, 0)
	b.flow(engine.ProtoUDP, "10.0.1.99", 67, "255.255.255.255", 68, time.Second, 2, 0)
	for i := range 30 {
		b.flow(engine.ProtoTCP, fmt.Sprintf("10.0.1.%d", i+1), 50000, "10.0.0.2", 443, time.Duration(i)*time.Second, 5, 0)
	}
	probePorts(b, engine.ProtoTCP, "10.99.1.1", "10.0.0.10", 100, 0, 50*time.Millisecond, 0)
	b.in.stats.Untracked, b.in.stats.Frames = 5, 1000
	in := b.done()
	fs := detectAll(t, in)
	for _, k := range []string{"pattern.dhcp-servers", "context.one-way", "context.table-full"} {
		if len(ofKind(in, fs, k)) != 1 {
			t.Errorf("%s: %d findings, want 1", k, len(ofKind(in, fs, k)))
		}
	}
	scan := ofKind(in, fs, "scan.port", "10.99.1.1")
	if len(scan) != 1 {
		t.Fatalf("scan.port: %d findings", len(scan))
	}
	if v, _ := numOf(scan[0], nOneWay); scan[0].grade != medium || v != 1 {
		t.Errorf("scan in a one-way capture: grade %d, one-way mark %d; want medium, 1", scan[0].grade, v)
	}

	b = newBuilder() // near misses: one DHCP server, both directions, nothing untracked
	b.flow(engine.ProtoUDP, "10.0.0.1", 67, "255.255.255.255", 68, 0, 2, 0)
	for i := range 30 {
		b.flow(engine.ProtoTCP, fmt.Sprintf("10.0.1.%d", i+1), 50000, "10.0.0.2", 443, time.Duration(i)*time.Second, 5, 5)
	}
	in = b.done()
	fs = detectAll(t, in)
	for _, k := range []string{"pattern.dhcp-servers", "context.one-way", "context.table-full"} {
		if len(ofKind(in, fs, k)) != 0 {
			t.Errorf("%s found on its near miss", k)
		}
	}
}

// In a capture of hours: a flow over nearly all of it is long-lived, with its share right (hours in
// nanoseconds times a million overflow int64); one reusing its ports 3 hours apart is not.
func TestLongLived(t *testing.T) {
	b := newBuilder()
	background(b, 5*time.Hour)
	long := b.flow(engine.ProtoTCP, "10.0.1.8", 34000, "10.0.0.35", 22, 0, 400, 400)
	reused := b.flow(engine.ProtoTCP, "10.0.1.80", 34000, "10.0.0.35", 22, 0, 2, 2)
	b.times(reused, time.Minute, 3*time.Hour)
	b.times(long, b.in.span.Start+time.Minute, b.in.span.End-time.Minute)
	in := b.done()
	fs := detectAll(t, in)
	check(t, in, fs, "pattern.long-lived", map[string]bool{"10.0.1.8": true, "10.0.1.80": false})
	got := ofKind(in, fs, "pattern.long-lived", "10.0.1.8")
	whole := in.span.End - in.span.Start
	if v, _ := numOf(got[0], nShare); v <= 900_000 || v != ppm(int64(whole-2*time.Minute), int64(whole)) {
		t.Errorf("share %d ppm of %v", v, whole)
	}
}

// Thousands of DNS sources over the threshold cost one pass over the flows, not one each (20,000
// passes over these 200,000 flows took over 10 s), and each has exactly its own flows (#71).
func TestDNSVolumeManySources(t *testing.T) {
	const sources, flows = 20_000, 200_000
	in := &input{endpoints: make([]engine.Endpoint, sources+2), flows: make([]engine.Flow, flows), totals: make([][2]engine.Bucket, flows),
		times: make([]engine.FlowTime, flows), facts: make([]engine.FlowFacts, flows)}
	const server, other = sources, sources + 1
	for i := range in.flows {
		fl := &in.flows[i]
		*fl = engine.Flow{ID: engine.FlowID(i), Proto: engine.ProtoUDP, A: other, B: server, APort: 9, BPort: 9}
		switch src := engine.EndpointID(i % sources); i / sources {
		case 0: // the source asks
			fl.A, fl.BPort = src, 53
			in.totals[i][0] = engine.Bucket{Packets: 100 + int64(src), Bytes: 250 * (100 + int64(src))}
		case 1: // seen from the server's answer first
			fl.A, fl.APort, fl.B = server, 53, src
			in.totals[i][1] = engine.Bucket{Packets: 1, Bytes: 250}
		}
	}
	r := &run{in: in, s: resolve(Config{})}
	t0 := time.Now()
	r.dnsVolume()
	if d := time.Since(t0); d > 5*time.Second {
		t.Errorf("%d sources over %d flows took %v", sources, flows, d)
	}
	if len(r.out) < maxPerKind {
		t.Fatalf("%d findings", len(r.out))
	}
	for _, f := range r.out {
		src := engine.FlowID(f.subject.Endpoints[0])
		if !slices.Equal(f.members, []engine.FlowID{src, src + sources}) {
			t.Fatalf("source %d has flows %v, want its question's and its answer's", src, f.members)
		}
	}
}

// conn.repeated's count and time belong together: the busiest window's (#95).
func TestRepeatedCountsWithinItsWindow(t *testing.T) {
	b := newBuilder()
	for i := range 1000 { // one every 7 s, 86 in 10 minutes, over nearly 2 hours
		b.flow(engine.ProtoTCP, "10.1.0.1", uint16(10000+i), "10.0.0.1", 443, time.Duration(i)*7*time.Second, 5, 5)
	}
	in := b.done()
	fs := ofKind(in, detectAll(t, in), "conn.repeated")
	if len(fs) != 1 {
		t.Fatalf("%d findings, want 1", len(fs))
	}
	n, _ := numOf(fs[0], nFlows)
	w, _ := numOf(fs[0], nWindow)
	if n != 86 || time.Duration(w) != 85*7*time.Second {
		t.Errorf("%d connections within %v, want 86 within 9m55s", n, time.Duration(w))
	}
}

// The packets an odd source sent don't include the answers to it (#95).
func TestOddAddressCountsWhatItSent(t *testing.T) {
	b := newBuilder()
	b.flow(engine.ProtoUDP, "240.0.0.1", 5000, "10.0.0.1", 80, 0, 3, 100)
	b.flow(engine.ProtoUDP, "10.0.0.2", 80, "240.0.0.1", 5001, 0, 50, 4)
	b.flow(engine.ProtoUDP, "10.0.0.3", 1, "10.0.0.3", 2, 0, 5, 6) // to itself: both ways are its own
	in := b.done()
	fs := detectAll(t, in)
	for addr, want := range map[string]int64{"240.0.0.1": 7, "10.0.0.3": 11} {
		got := ofKind(in, fs, "header.odd-address", addr)
		if len(got) != 1 {
			t.Fatalf("%s: %d findings", addr, len(got))
		}
		if v, _ := numOf(got[0], nPackets); v != want {
			t.Errorf("%s sent %d packets, want %d", addr, v, want)
		}
	}
}
