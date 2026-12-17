package cases

import (
	"math/rand/v2"
	"net/netip"
	"time"
)

// outlierFamily: an endpoint opening connections to 150 hosts and one contacted by 150 clients,
// each with a near miss of 25.
func outlierFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	s := time.Second
	r := b.rand("outlier")
	src := host4(99, 8, 1)
	for i := range 150 {
		b.session(r, 30*s+time.Duration(i)*s, src, host4(0, 4, byte(2+i)), uint16(40000+i), 80, 300, 2000)
	}
	b.want(Expect{Kind: "outlier.fan-out", Subject: eps(src), From: dur(30 * s), To: dur(180 * s)})
	src = host4(99, 8, 2)
	for i := range 25 {
		b.session(r, 40*s+time.Duration(i)*4*s, src, host4(0, 5, byte(2+i)), uint16(40000+i), 80, 300, 2000)
	}
	b.wantNot(Expect{Kind: "outlier.fan-out", Subject: eps(src), Why: "25 peers, under 50"})
	dst := host4(0, 0, 30)
	for i := range 150 {
		b.session(r, 60*s+time.Duration(i)*s, host4(0, 6, byte(2+i)), dst, uint16(40000+i), 8443, 300, 2000)
	}
	b.want(Expect{Kind: "outlier.fan-in", Subject: eps(dst), From: dur(60 * s), To: dur(210 * s)})
	dst = host4(0, 0, 31)
	for i := range 25 {
		b.session(r, 70*s+time.Duration(i)*4*s, host4(0, 7, byte(2+i)), dst, uint16(40000+i), 8443, 300, 2000)
	}
	b.wantNot(Expect{Kind: "outlier.fan-in", Subject: eps(dst), Why: "25 peers, under 50"})
}

// patternFamily: beaconing, a long-lived flow, amplification, port 53 volume, two DHCP servers
// and a one-sided flow, each with a near miss (the DHCP one is in the header family), in twelve
// minutes of background.
func patternFamily(b *builder) {
	const length = 12 * time.Minute
	b.background(length, 60, 2)
	s, ms := time.Second, time.Millisecond

	// beacon.connection: a short connection every 60 s ± 1 s; the near miss jitters ± 18 s.
	{
		r := b.rand("beacon")
		beacon := func(src, dst netip.Addr, jitter time.Duration) {
			for i := range 10 {
				at := 30*s + time.Duration(i)*60*s + time.Duration(r.Int64N(int64(2*jitter))) - jitter
				b.session(r, at, src, dst, uint16(41000+i), 443, 400, 900)
			}
		}
		beacon(client(5), netip.MustParseAddr("203.0.113.50"), s)
		b.want(Expect{Kind: "beacon.connection", Subject: eps(client(5), netip.MustParseAddr("203.0.113.50")), From: dur(29 * s), To: dur(571 * s)})
		beacon(client(7), netip.MustParseAddr("203.0.113.51"), 18*s)
		b.wantNot(Expect{Kind: "beacon.connection", Subject: eps(client(7), netip.MustParseAddr("203.0.113.51")), Why: "60 s ± 18 s: 30 % jitter"})
		// SSDP searches to the multicast group on the positive's schedule, each from its own port.
		ssdp := netip.MustParseAddr("239.255.255.250")
		for i := range 10 {
			at := 35*s + time.Duration(i)*60*s + time.Duration(r.Int64N(int64(2*s))) - s
			b.udp(at, client(16), ssdp, uint16(41300+i), 1900, 120)
		}
		b.wantNot(Expect{Kind: "beacon.connection", Subject: eps(client(16), ssdp), Why: "multicast is no beacon (D208(1))"})
	}

	// pattern.long-lived near misses: the whole capture, but under an hour (D184), and half of it.
	{
		r := b.rand("long-lived")
		b.longLived(r, client(6), 0, length, 41100)
		b.wantNot(Expect{Kind: "pattern.long-lived", Subject: eps(client(6), host4(0, 0, 35)), Why: "the whole capture, but 12 minutes"})
		b.longLived(r, client(8), 3*time.Minute, 9*time.Minute, 41101)
		b.wantNot(Expect{Kind: "pattern.long-lived", Subject: eps(client(8), host4(0, 0, 35)), Why: "half the capture"})
	}

	// pattern.amplification: 2,500 NTP replies of 468 B from 50 sources, no requests (1.2 MB); the
	// near miss is a client's own lookups.
	{
		r, victim := b.rand("amplification"), client(150) // outside the background: its span is the attack
		for i := range 2500 {
			b.udp(100*s+time.Duration(i)*24*ms, outside(256+i%50), victim, 123, 40000, 468-28)
		}
		b.want(Expect{Kind: "pattern.amplification", Subject: eps(victim), From: dur(100 * s), To: dur(160 * s)})
		c := client(10)
		at := 200 * s
		for i := range 300 {
			at += time.Duration(200+r.IntN(1600)) * ms
			b.udp(at, c, dnsServer, uint16(41200+i), 53, 40)
			b.udp(at+time.Duration(1+r.IntN(4))*ms, dnsServer, c, 53, uint16(41200+i), 120)
		}
		b.wantNot(Expect{Kind: "pattern.amplification", Subject: eps(c), Why: "its own lookups: replies 3 × the queries, far under 1 MB"})
	}

	// pattern.dns-volume: 5,000 queries of 250 B from one client; the near miss sends 300 of 60 B.
	{
		r, c := b.rand("dns-volume"), client(151)
		for i := range 5000 {
			b.udp(60*s+time.Duration(i)*100*ms, c, dnsServer, uint16(42000+i%8000), 53, 250-28)
		}
		b.want(Expect{Kind: "pattern.dns-volume", Subject: eps(c), From: dur(60 * s), To: dur(560 * s)})
		c = client(12)
		at := 90 * s
		for i := range 300 {
			at += time.Duration(500+r.IntN(3000)) * ms
			b.udp(at, c, dnsServer, uint16(43000+i), 53, 60-28)
			b.udp(at+time.Duration(1+r.IntN(4))*ms, dnsServer, c, 53, uint16(43000+i), 100)
		}
		b.wantNot(Expect{Kind: "pattern.dns-volume", Subject: eps(c), Why: "300 queries of 60 B"})
	}

	// pattern.dhcp-servers: two endpoints answering from UDP 67.
	{
		bcast := netip.MustParseAddr("255.255.255.255")
		for i, srv := range []netip.Addr{host4(0, 0, 1), host4(0, 1, 99)} {
			for j := range 5 {
				b.udp(300*s+time.Duration(j*10+i)*s, srv, bcast, 67, 68, 300)
			}
		}
		b.want(Expect{Kind: "pattern.dhcp-servers", Subject: eps(host4(0, 0, 1), host4(0, 1, 99)), From: dur(300 * s), To: dur(342 * s)})
	}

	// pattern.asymmetric: 50 MB up against 200 KB down; the near miss is 2 MB at 3 : 1.
	{
		r := b.rand("asymmetric")
		upload := func(c, dst netip.Addr, port uint16, from time.Duration, up, down int) {
			k := b.conn(r, c, dst, port, 443)
			k.gap, k.ackEvery = 10*ms, 16 // about 100 segments a second (no rate spike), stretch ACKs
			t := k.open(from)
			for range 50 {
				t = k.exchange(t+ms, up/50, down/50)
			}
			k.close(t)
		}
		upload(client(13), netip.MustParseAddr("203.0.113.60"), 44000, 120*s, 50<<20, 200<<10)
		b.want(Expect{Kind: "pattern.asymmetric", Subject: eps(client(13), netip.MustParseAddr("203.0.113.60"))})
		upload(client(14), netip.MustParseAddr("203.0.113.61"), 44001, 400*s, 3<<19, 1<<19)
		b.wantNot(Expect{Kind: "pattern.asymmetric", Subject: eps(client(14), netip.MustParseAddr("203.0.113.61")), Why: "2 MB at 3 : 1"})
	}
}

// longLived is an SSH flow to 10.0.0.35 with an exchange every 5 s from from to to.
func (b *builder) longLived(r *rand.Rand, c netip.Addr, from, to time.Duration, port uint16) {
	k := b.conn(r, c, host4(0, 0, 35), port, 22)
	t := k.open(from)
	for t+5*time.Second < to {
		t = k.exchange(t+5*time.Second-k.rtt*2, 48, 48)
	}
}

// longLivedFamily: an SSH flow across a capture of 62 minutes (D184: at least an hour and 90 %);
// the near miss lasts 50 minutes of it.
func longLivedFamily(b *builder) {
	const length = 62 * time.Minute
	b.background(length, 10, 1)
	r := b.rand("long-lived")
	b.longLived(r, client(6), 0, length, 41100)
	b.want(Expect{Kind: "pattern.long-lived", Subject: Subject{Endpoints: []string{client(6).String(), "10.0.0.35"}, Ports: []uint16{41100, 22}},
		From: dur(0)})
	b.post = func(p []Packet) []Packet { // the flow ends the capture
		b.c.Findings[0].To = dur(p[len(p)-1].At)
		return p
	}
	b.longLived(r, client(8), 6*time.Minute, 56*time.Minute, 41101)
	b.wantNot(Expect{Kind: "pattern.long-lived", Subject: eps(client(8), host4(0, 0, 35)), Why: "50 minutes: 81 % of the capture"})
}
