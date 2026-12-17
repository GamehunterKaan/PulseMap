package cases

import (
	"net/netip"
	"time"
)

// steady sends n packets a second from a to b (UDP between ports 6000) from t0 for d.
func (b *builder) steady(a, c netip.Addr, t0, d time.Duration, n int, port uint16) {
	step := time.Second / time.Duration(n)
	for at := t0; at < t0+d; at += step {
		b.udp(at, a, c, port, port, 100)
	}
}

// burstTCP sends n packets a second of ACKed data from a to c for d, from t0.
func (b *builder) burstTCP(a, c netip.Addr, port uint16, t0, d time.Duration, n int) {
	k := b.conn(b.rand("burst"+a.String()+c.String()), a, c, port, 443)
	t := k.open(t0)
	step := time.Second / time.Duration(n)
	for ; t < t0+d; t += step {
		k.seg(t, true, psh|ack, 500)
	}
	k.close(t)
}

// spikeFamily: a capture spike, a protocol spike, an endpoint, conversation and broadcast spike,
// each with a near miss (the endpoint's twice: under its floor, and inside a conversation's spike), in five minutes of background at about 120 packets a second.
func spikeFamily(b *builder) {
	const length = 5 * time.Minute
	b.background(length, 60, 9)
	s := time.Second

	// spike.capture: 1,500 packets a second for 2 s, among 100 fresh pairs (no endpoint or
	// conversation spike); its TCP and UDP rise with it. 6 × for 2 s is the near miss.
	wave := func(t0 time.Duration, rate int, subnet byte) {
		for i := range 2 * rate {
			at := t0 + time.Duration(i)*s/time.Duration(rate)
			a, c := host4(subnet, 0, byte(2+i%100)), host4(subnet, 1, byte(2+i%100))
			if i%7 == 0 {
				b.udp(at, a, c, 7000, 7000, 100)
			} else {
				b.tcp(at, seg{src: a, dst: c, sp: 7000, dp: 7001, flags: psh | ack, seq: uint32(i) * 500, ack: 1, win: window, payload: 500})
			}
		}
	}
	wave(100*s, 4000, 20)
	b.want(Expect{Kind: "spike.capture", From: dur(100 * s), To: dur(102 * s)})
	b.want(Expect{Kind: "spike.protocol", Proto: "tcp", From: dur(100 * s), To: dur(102 * s), Cross: true})
	wave(200*s, 1200, 21)
	b.wantNot(Expect{Kind: "spike.capture", From: dur(200 * s), To: dur(202 * s), Why: "about 5 × the median second"})

	// spike.protocol: UDP from its usual few a second to 300 for 2 s, the total under 10 ×; ICMP at
	// 5 × its usual second is the near miss.
	pinger := client(30)
	for at := time.Duration(0); at < length; at += 250 * time.Millisecond {
		b.icmp(at, pinger, dnsServer, echo(false, false), 0, 56)
	}
	b.steady(host4(22, 0, 1), host4(22, 0, 2), 120*s, 2*s, 300, 7100)
	// UDP's peaks are one finding: the capture spike's at 100 s, this one, the broadcast storm's
	// and the capture near miss's at 200 s.
	b.want(Expect{Kind: "spike.protocol", Proto: "udp", From: dur(100 * s), To: dur(202 * s)})
	for i := range 40 {
		b.icmp(220*s+time.Duration(i)*50*time.Millisecond, host4(22, 0, 3), dnsServer, echo(false, false), 0, 56)
	}
	b.wantNot(Expect{Kind: "spike.protocol", Proto: "icmp", From: dur(220 * s), To: dur(222 * s), Why: "5 × its usual second"})

	// spike.endpoint: 10 a second, then 250 a second for 3 s spread over 10 peers (no conversation
	// spike); the near miss peaks at 150.
	endpointSpike := func(e netip.Addr, peak int, t0 time.Duration, subnet byte) {
		for i := range 10 {
			b.burstTCP(e, host4(subnet, 2, byte(2+i)), uint16(7200+i), 0, length, 1)
		}
		for i := range 10 {
			b.burstTCP(e, host4(subnet, 3, byte(2+i)), uint16(7300+i), t0, 3*s, peak/10)
		}
	}
	endpointSpike(host4(99, 9, 1), 250, 150*s, 23)
	b.want(Expect{Kind: "spike.endpoint", Subject: eps(host4(99, 9, 1)), From: dur(150 * s), To: dur(153 * s)})
	endpointSpike(host4(99, 9, 4), 150, 250*s, 24)
	b.wantNot(Expect{Kind: "spike.endpoint", Subject: eps(host4(99, 9, 4)), Why: "150 a second, under 200"})

	// spike.conversation: 10 a second, then 300 for 2 s, between two endpoints busy with others
	// (no endpoint spike); the near miss rises 5 ×.
	convSpike := func(a, c netip.Addr, peak int, t0 time.Duration, subnet byte) {
		for i := range 5 {
			b.burstTCP(a, host4(subnet, 4, byte(2+i)), uint16(7400+i), 0, length, 10)
			b.burstTCP(host4(subnet, 5, byte(2+i)), c, uint16(7500+i), 0, length, 10)
		}
		b.burstTCP(a, c, 7600, 0, length, 10)
		b.burstTCP(a, c, 7601, t0, 2*s, peak)
	}
	convSpike(host4(99, 9, 2), host4(0, 0, 32), 300, 160*s, 25)
	b.want(Expect{Kind: "spike.conversation", Subject: eps(host4(99, 9, 2), host4(0, 0, 32)), From: dur(160 * s), To: dur(162 * s)})
	convSpike(host4(99, 9, 3), host4(0, 0, 33), 40, 260*s, 26)
	b.wantNot(Expect{Kind: "spike.conversation", Subject: eps(host4(99, 9, 3), host4(0, 0, 33)), Why: "5 × its usual second"})
	// A conversation spiking alone: its two ends spike only through it, so they are no endpoint
	// spikes of their own.
	lone, other := host4(99, 9, 6), host4(0, 0, 34)
	b.burstTCP(lone, other, 7610, 0, length, 1) // few, so TCP's usual second keeps the 100 s wave over 10 ×
	b.burstTCP(lone, other, 7611, 280*s, 2*s, 300)
	b.want(Expect{Kind: "spike.conversation", Subject: eps(lone, other), From: dur(280 * s), To: dur(282 * s)})
	for _, e := range []netip.Addr{lone, other} {
		b.wantNot(Expect{Kind: "spike.endpoint", Subject: eps(e), Why: "folded into the conversation's spike (D208(3))"})
	}

	// spike.broadcast: 1,000 a second to 255.255.255.255 for 3 s (an address with few active
	// seconds needs 10 × the packet floor), which UDP shows too; mDNS steady at 3 a second is the
	// near miss.
	bcast, mdns := netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("224.0.0.251")
	b.steady(host4(99, 9, 5), bcast, 180*s, 3*s, 1000, 7700)
	b.want(Expect{Kind: "spike.broadcast", Subject: eps(bcast), From: dur(180 * s), To: dur(183 * s)})
	b.steady(client(31), mdns, 0, length, 3, 5353)
	b.wantNot(Expect{Kind: "spike.broadcast", Subject: eps(mdns), Why: "steady at 3 a second"})
}
