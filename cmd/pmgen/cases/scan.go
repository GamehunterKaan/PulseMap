package cases

import (
	"math/rand/v2"
	"net/netip"
	"time"
)

// answer is how a probe's target answers.
type answer int

const (
	silent   answer = iota
	refused         // RST
	accepted        // SYN-ACK, then the prober's RST
)

// probe sends one SYN (or, with flags, any flags) from src to dst:dp and the target's answer.
func (b *builder) probe(r *rand.Rand, at time.Duration, src, dst netip.Addr, sp, dp uint16, flags byte, a answer) {
	seq := r.Uint32()
	b.tcp(at, seg{src: src, dst: dst, sp: sp, dp: dp, flags: flags, seq: seq, win: 1024})
	rtt := time.Duration(1+r.IntN(5)) * time.Millisecond
	switch a {
	case refused:
		b.tcp(at+rtt, seg{src: dst, dst: src, sp: dp, dp: sp, flags: rst | ack, ack: seq + 1})
	case accepted:
		s := r.Uint32()
		b.tcp(at+rtt, seg{src: dst, dst: src, sp: dp, dp: sp, flags: syn | ack, seq: s, ack: seq + 1, win: window})
		b.tcp(at+2*rtt, seg{src: src, dst: dst, sp: sp, dp: dp, flags: rst, seq: seq + 1})
	}
}

// answers spreads n probes' answers: so many refused and accepted, the rest silent, shuffled.
func answers(r *rand.Rand, n, refusedN, acceptedN int) []answer {
	a := make([]answer, n)
	for i := range refusedN {
		a[i] = refused
	}
	for i := range acceptedN {
		a[refusedN+i] = accepted
	}
	r.Shuffle(n, func(i, j int) { a[i], a[j] = a[j], a[i] })
	return a
}

// host4 is an address in 10.a.b.c.
func host4(a, b, c byte) netip.Addr { return netip.AddrFrom4([4]byte{10, a, b, c}) }

// scanFamily: port scans, sweeps, ping sweeps, a slow scan, odd flags and a UDP scan, each with a
// near miss, in ten minutes of background (M3-pmgen-cases.md "scan").
func scanFamily(b *builder) {
	const length = 10 * time.Minute
	b.background(length, 60, 2)
	s := time.Second

	// scan.port: 100 ports in 5 s, 90 refused, 5 accepted, 5 silent.
	{
		r, src, dst := b.rand("scan.port"), host4(99, 1, 1), host4(0, 0, 10)
		t0 := 60 * s
		for i, a := range answers(r, 100, 90, 5) {
			b.probe(r, t0+time.Duration(i)*50*time.Millisecond, src, dst, 40001, uint16(1+i), syn, a)
		}
		b.want(Expect{Kind: "scan.port", Subject: eps(src, dst), From: dur(t0), To: dur(t0 + 5*s)})
		src, dst = host4(99, 1, 2), host4(0, 0, 11)
		t0 = 120 * s
		for i, a := range answers(r, 14, 12, 1) {
			b.probe(r, t0+time.Duration(i)*350*time.Millisecond, src, dst, 40002, uint16(1+i), syn, a)
		}
		b.wantNot(Expect{Kind: "scan.port", Subject: eps(src, dst), Why: "14 ports in 5 s, under 20"})
	}

	// scan.sweep: one TCP port on 80 hosts in 10 s, 10 answering.
	{
		r, src := b.rand("scan.sweep"), host4(99, 2, 1)
		t0 := 180 * s
		for i, a := range answers(r, 80, 5, 5) {
			b.probe(r, t0+time.Duration(i)*125*time.Millisecond, src, host4(0, 2, byte(2+i)), 40003, 445, syn, a)
		}
		b.want(Expect{Kind: "scan.sweep", Subject: eps(src), From: dur(t0), To: dur(t0 + 10*s)})
		src, t0 = host4(99, 2, 2), 240*s
		for i, a := range answers(r, 20, 2, 1) {
			b.probe(r, t0+time.Duration(i)*500*time.Millisecond, src, host4(0, 3, byte(2+i)), 40004, 445, syn, a)
		}
		b.wantNot(Expect{Kind: "scan.sweep", Subject: eps(src), Why: "20 hosts in 10 s, under 30"})
	}

	// scan.ping: echo requests to 64 hosts in 8 s, 20 replying.
	{
		r, src := b.rand("scan.ping"), host4(99, 2, 3)
		pingSweep := func(src netip.Addr, t0 time.Duration, subnet byte, hosts, replies int) {
			for i := range hosts {
				at, dst := t0+time.Duration(i)*125*time.Millisecond, host4(0, subnet, byte(2+i))
				b.icmp(at, src, dst, echo(false, false), 0, 56)
				if i < replies {
					b.icmp(at+time.Duration(1+r.IntN(5))*time.Millisecond, dst, src, echo(false, true), 0, 56)
				}
			}
		}
		t0 := 300 * s
		pingSweep(src, t0, 4, 64, 20)
		b.want(Expect{Kind: "scan.ping", Subject: eps(src), From: dur(t0), To: dur(t0 + 8*s)})
		src = host4(99, 2, 4)
		pingSweep(src, 330*s, 5, 20, 20)
		b.wantNot(Expect{Kind: "scan.ping", Subject: eps(src), Why: "20 hosts, under 30"})
	}

	// scan.slow: a new port every 15 s, 30 ports over 450 s, refused.
	{
		r, src, dst := b.rand("scan.slow"), host4(99, 3, 1), host4(0, 0, 12)
		t0 := 30 * s
		for i := range 30 {
			b.probe(r, t0+time.Duration(i)*15*s, src, dst, uint16(41000+i), uint16(1000+i), syn, refused)
		}
		b.want(Expect{Kind: "scan.slow", Subject: eps(src, dst), From: dur(t0), To: dur(t0 + 435*s)})
		src = host4(99, 3, 2)
		for i := range 12 {
			b.probe(r, t0+7*s+time.Duration(i)*37*s, src, dst, uint16(42000+i), uint16(2000+i), syn, refused)
		}
		b.wantNot(Expect{Kind: "scan.slow", Subject: eps(src, dst), Why: "12 ports over 450 s, under 20"})
	}

	// scan.odd-flags: 10 NULL, 10 FIN-only and 10 Xmas probes to ports 1–30, refused; also a
	// port scan by its count. The near miss: 20 connections open before the capture began.
	{
		r, src, dst := b.rand("scan.odd-flags"), host4(99, 4, 1), host4(0, 0, 13)
		t0 := 400 * s
		for i := range 30 {
			flags := []byte{0, fin, fin | psh | urg}[i/10]
			b.probe(r, t0+time.Duration(i)*100*time.Millisecond, src, dst, 40005, uint16(1+i), flags, refused)
		}
		b.want(Expect{Kind: "scan.odd-flags", Subject: eps(src), From: dur(t0), To: dur(t0 + 3*s)})
		b.want(Expect{Kind: "scan.port", Subject: eps(src, dst), From: dur(t0), To: dur(t0 + 3*s), Cross: true})
		for i := range 20 { // mid-flow: data both ways from the first packet, no SYN seen
			k := b.conn(r, client(i), webServers[i%2], uint16(40100+i), 443) // below the background's ports
			t := time.Duration(i) * 10 * time.Millisecond
			for range 3 {
				t = k.exchange(t, 300, 2000) + 2*s
			}
		}
		b.wantNot(Expect{Kind: "scan.odd-flags", Subject: eps(client(0)), Why: "20 connections already open when the capture began: mid-flow is no scan"})
	}

	// scan.udp: 50 UDP ports in 5 s, 45 answered port unreachable.
	{
		r, src, dst := b.rand("scan.udp"), host4(99, 5, 1), host4(0, 0, 14)
		udpScan := func(src netip.Addr, t0 time.Duration, ports, unreachable int, step time.Duration) {
			for i := range ports {
				at := t0 + time.Duration(i)*step
				b.udp(at, src, dst, 40006, uint16(3000+i), 0)
				if i < unreachable {
					b.icmp(at+time.Duration(1+r.IntN(3))*time.Millisecond, dst, src, 3, 3, 28)
				}
			}
		}
		t0 := 450 * s
		udpScan(src, t0, 50, 45, 100*time.Millisecond)
		b.want(Expect{Kind: "scan.udp", Subject: eps(src, dst), From: dur(t0), To: dur(t0 + 5*s)})
		src = host4(99, 5, 2)
		udpScan(src, 500*s, 10, 9, 500*time.Millisecond)
		b.wantNot(Expect{Kind: "scan.udp", Subject: eps(src, dst), Why: "10 ports, under 20"})
	}
}
