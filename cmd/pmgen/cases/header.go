package cases

import (
	"net/netip"
	"time"
)

// headerFamily: odd addresses, unusual IP protocols, small fragments and injected RSTs, each with
// a near miss, plus the DHCP near miss, in five minutes of background.
func headerFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	s, ms := time.Second, time.Millisecond
	bcast := netip.MustParseAddr("255.255.255.255")

	// header.odd-address: a loopback source, a multicast source, a host sending to itself; a DHCP
	// discover from 0.0.0.0 is normal.
	{
		lo, mc, self := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("224.0.0.5"), client(12)
		for i := range 5 {
			at := 30*s + time.Duration(i)*s
			b.udp(at, lo, host4(0, 0, 36), 5000, 5000, 40)
			b.udp(at+100*ms, mc, host4(0, 0, 36), 5000, 5000, 40)
			b.udp(at+200*ms, self, self, 5000, 5000, 40)
		}
		for _, a := range []netip.Addr{lo, mc, self} {
			b.want(Expect{Kind: "header.odd-address", Subject: eps(a), From: dur(30 * s), To: dur(35 * s)})
		}
		for i := range 5 {
			b.udp(60*s+time.Duration(i)*s, netip.IPv4Unspecified(), bcast, 68, 67, 300)
		}
		b.wantNot(Expect{Kind: "header.odd-address", Subject: eps(netip.IPv4Unspecified()), Why: "a DHCP discover from 0.0.0.0: normal"})
	}

	// pattern.dhcp-servers near miss: one server answering 20 clients.
	for i := range 20 {
		b.udp(70*s+time.Duration(i)*s, host4(0, 0, 1), bcast, 67, 68, 300)
	}
	b.wantNot(Expect{Kind: "pattern.dhcp-servers", Subject: eps(host4(0, 0, 1)), Why: "one DHCP server"})

	// header.ip-proto: protocol 253 (experimental) both ways; IGMP is infrastructure and GRE a
	// common tunnel (D184(2)).
	{
		c, peer := client(13), netip.MustParseAddr("198.18.2.7")
		for i := range 10 {
			at := 90*s + time.Duration(i)*s
			b.raw(at, c, peer, 253, 40)
			b.raw(at+10*ms, peer, c, 253, 40)
		}
		b.want(Expect{Kind: "header.ip-proto", Subject: eps(c, peer), From: dur(90 * s), To: dur(100 * s)})
		for i := range 10 {
			b.raw(100*s+time.Duration(i)*5*s, client(14), netip.MustParseAddr("224.0.0.22"), 2, 8)
		}
		b.wantNot(Expect{Kind: "header.ip-proto", Subject: eps(client(14)), Why: "IGMP is infrastructure"})
		gre := netip.MustParseAddr("198.18.2.8")
		for i := range 10 {
			at := 110*s + time.Duration(i)*s
			b.raw(at, client(15), gre, 47, 100)
			b.raw(at+10*ms, gre, client(15), 47, 100)
		}
		b.wantNot(Expect{Kind: "header.ip-proto", Subject: eps(client(15), gre), Why: "GRE is a common tunnel"})
	}

	// header.fragments: 200 later fragments of 24 B; the near miss fragments 30 datagrams of 8 KB.
	{
		src, dst := host4(99, 12, 1), host4(0, 0, 37)
		for i := range 200 {
			b.fragment(150*s+time.Duration(i)*10*ms, src, dst, 8+8*(i%50), 24, i%50 != 49)
		}
		b.want(Expect{Kind: "header.fragments", Subject: eps(src), From: dur(150 * s), To: dur(152 * s)})
		src = client(15)
		for i := range 30 {
			at := 170*s + time.Duration(i)*s
			for off := 0; off < 8000; off += 1480 {
				b.fragment(at+time.Duration(off/1480)*ms, src, dst, off, min(1480, 8008-off), off+1480 < 8008)
			}
		}
		b.wantNot(Expect{Kind: "header.fragments", Subject: eps(src), Why: "fragments of 1,480 B: not small"})
	}

	// header.ttl: a server's segments at TTL 64, RSTs that way at TTL 245; the near miss varies
	// between 63 and 64.
	{
		r := b.rand("header.ttl")
		srv, c := host4(0, 0, 38), client(16)
		k := b.conn(r, c, srv, 45000, 443)
		k.ttlS = 64
		t := k.exchange(k.open(200*s), 300, 5000)
		for range 3 {
			k.ttlS = 245 // from 255, a router's: hosts start at 64 or 128 (D184(1))
			k.seg(t, false, rst|ack, 0)
			k.ttlS = 64
			t = k.exchange(t+ms, 300, 3000)
		}
		k.close(t)
		b.want(Expect{Kind: "header.ttl", Subject: Subject{Endpoints: []string{c.String(), srv.String()}, Ports: []uint16{45000, 443}}, From: dur(200 * s), To: dur(201 * s)})
		srv, c = host4(0, 0, 40), client(17)
		k = b.conn(r, c, srv, 45001, 443)
		t = k.open(220 * s)
		for i := range 10 {
			k.ttlS = byte(63 + i%2)
			t = k.exchange(t, 300, 2000)
		}
		k.close(t)
		b.wantNot(Expect{Kind: "header.ttl", Subject: eps(c, srv), Why: "TTL 63 and 64: one hop of difference"})
	}
}

// watchFamily: a telnet connection matching the rule "tcp port 23"; one to port 2323 doesn't.
func watchFamily(b *builder) {
	b.background(2*time.Minute, 30, 2)
	s := time.Second
	b.c.Rules = []Rule{{Name: "telnet", Filter: "tcp port 23", Grade: "high"}}
	r, srv := b.rand("watch"), host4(0, 0, 40)
	b.session(r, 30*s, client(20), srv, 46000, 23, 200, 400)
	b.want(Expect{Kind: "watch", Rule: "telnet", Subject: eps(client(20), srv), From: dur(30 * s), To: dur(31 * s)})
	b.session(r, 60*s, client(21), srv, 46001, 2323, 200, 400)
	b.wantNot(Expect{Kind: "watch", Rule: "telnet", Subject: eps(client(21), srv), Why: "port 2323 is not 23"})
}
