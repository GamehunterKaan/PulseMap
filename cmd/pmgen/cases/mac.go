package cases

import (
	"net/netip"
	"time"
)

// macAt is a made-up MAC ending in n.
func macAt(n byte) [6]byte { return [6]byte{0x02, 0, 0, 0, 0, n} }

// macFamily: a MAC change (by ARP and by IPv6 neighbour discovery), two MACs at once,
// gratuitous announcements and an address sweep, each with a near miss, and the router
// advertisement near miss, in five minutes of background (D191(7)).
func macFamily(b *builder) {
	const length = 5 * time.Minute
	b.background(length, 60, 2)
	s, ms := time.Second, time.Millisecond
	asker := client(0)

	// mac.change: 10.0.1.20 answers from :01 for 100 s, then from :02; fd00:0:0:1::20 likewise by
	// solicited advertisements. The near miss is one address in two VLANs.
	addr := client(18)
	for i := range 28 {
		m := macAt(1)
		if i >= 10 {
			m = macAt(2)
		}
		b.arp(10*s+time.Duration(i)*10*s, 0, 2, m, addr, asker)
	}
	b.want(Expect{Kind: "mac.change", Subject: Subject{Addresses: []string{addr.String()}}, From: dur(100 * s), To: dur(110 * s)})
	v6, solicitor := netip.MustParseAddr("fd00:0:0:1::20"), netip.MustParseAddr("fd00:0:0:1::2")
	for i := range 28 {
		m := macAt(3)
		if i >= 10 {
			m = macAt(4)
		}
		at := 15*s + time.Duration(i)*10*s
		b.nd(at, 135, solicitor, v6, v6, 0, macAt(9))
		b.nd(at+ms, 136, v6, solicitor, v6, 0x60, m)
	}
	b.want(Expect{Kind: "mac.change", Subject: Subject{Addresses: []string{v6.String()}}, From: dur(105 * s), To: dur(115 * s)})
	both := client(19)
	for i := range 20 {
		b.arp(12*s+time.Duration(i)*10*s, 10, 2, macAt(5), both, asker)
		b.arp(13*s+time.Duration(i)*10*s, 20, 2, macAt(6), both, asker)
	}
	b.wantNot(Expect{Kind: "mac.change", Subject: Subject{Addresses: []string{both.String()}, VLAN: 10}, Why: "one MAC per VLAN: normal (M5)"})
	b.wantNot(Expect{Kind: "mac.change", Subject: Subject{Addresses: []string{both.String()}, VLAN: 20}, Why: "one MAC per VLAN: normal (M5)"})

	// mac.two-macs: the gateway claimed by its MAC and by :66, alternately every 2 s for 30 s.
	gw := host4(0, 0, 1)
	for i := range 15 {
		m := mac(gw)
		if i%2 == 1 {
			m = macAt(0x66)
		}
		b.arp(150*s+time.Duration(i)*2*s, 0, 2, m, gw, client(1))
	}
	b.want(Expect{Kind: "mac.two-macs", Subject: Subject{Addresses: []string{gw.String()}}, From: dur(150 * s), To: dur(178 * s)})

	// mac.gratuitous: 500 announcements at 50 a second; 3 at start-up is the near miss.
	g := client(40)
	for i := range 500 {
		b.arp(200*s+time.Duration(i)*20*ms, 0, 1, macAt(0x77), g, g)
	}
	b.want(Expect{Kind: "mac.gratuitous", Subject: Subject{Addresses: []string{g.String()}}, From: dur(200 * s), To: dur(210 * s)})
	g = client(41)
	for i := range 3 {
		b.arp(5*s+time.Duration(i)*s, 0, 1, macAt(0x78), g, g)
	}
	b.wantNot(Expect{Kind: "mac.gratuitous", Subject: Subject{Addresses: []string{g.String()}}, Why: "3 at start-up"})

	// mac.sweep: one sender asking for all of 10.0.2.0/24 in 10 s, and nothing else; the near
	// miss asks for 10.
	sweeper := host4(0, 2, 5)
	for i := range 254 {
		if t := host4(0, 2, byte(1+i)); t != sweeper {
			b.arp(230*s+time.Duration(i)*39*ms, 0, 1, macAt(0x80), sweeper, t)
		}
	}
	b.want(Expect{Kind: "mac.sweep", Subject: Subject{Addresses: []string{sweeper.String()}}, From: dur(230 * s), To: dur(240 * s)})
	sweeper = host4(0, 2, 6)
	for i := range 10 {
		b.arp(260*s+time.Duration(i)*s, 0, 1, macAt(0x81), sweeper, host4(0, 3, byte(1+i)))
	}
	b.wantNot(Expect{Kind: "mac.sweep", Subject: Subject{Addresses: []string{sweeper.String()}}, Why: "10 addresses, under 50"})

	// icmp-msg.router-adv near miss: one router, every 200 s.
	r1 := netip.MustParseAddr("fe80::1")
	b.routerAdv(20*s, r1)
	b.routerAdv(220*s, r1)
	b.wantNot(Expect{Kind: "icmp-msg.router-adv", Subject: eps(r1), Why: "one router"})
}

// arpOnlyFamily: a capture of ARP alone, as an ARP spoofing lab records it (no IP packet, so no
// span): clients asking for each other, and the gateway claimed by its MAC and by :66 alternately
// every 2 s for 30 s; the near miss is a client's 3 announcements at start-up. Its first packet is
// ARP, at 0.
func arpOnlyFamily(b *builder) {
	s := time.Second
	for i := range 20 {
		at := time.Duration(i) * 3 * s
		a, c := client(i%5), client(5+i%5)
		b.arp(at, 0, 1, mac(a), a, c)
		b.arp(at+10*time.Millisecond, 0, 2, mac(c), c, a)
	}
	gw := host4(0, 0, 1)
	for i := range 15 {
		m := mac(gw)
		if i%2 == 1 {
			m = macAt(0x66)
		}
		b.arp(10*s+time.Duration(i)*2*s, 0, 2, m, gw, client(1))
	}
	b.want(Expect{Kind: "mac.two-macs", Subject: Subject{Addresses: []string{gw.String()}}, From: dur(10 * s), To: dur(38 * s)})
	g := client(41)
	for i := range 3 {
		b.arp(5*s+time.Duration(i)*s, 0, 1, macAt(0x78), g, g)
	}
	b.wantNot(Expect{Kind: "mac.gratuitous", Subject: Subject{Addresses: []string{g.String()}}, Why: "3 at start-up"})
}
