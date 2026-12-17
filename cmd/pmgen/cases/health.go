package cases

import (
	"net/netip"
	"time"
)

// icmpFamily: an ICMP burst, unreachable and time-exceeded storms, redirects and two routers
// advertising, each with a near miss (the router one is in the mac family), in five minutes of
// background.
func icmpFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	s, ms := time.Second, time.Millisecond

	// icmp-msg.burst: echo requests at 200 a second for 3 s; the near miss sends 30 a second.
	src, dst := host4(99, 10, 1), host4(0, 0, 34)
	for i := range 600 {
		b.icmp(30*s+time.Duration(i)*5*ms, src, dst, echo(false, false), 0, 56)
	}
	b.want(Expect{Kind: "icmp-msg.burst", Subject: eps(src), From: dur(30 * s), To: dur(33 * s)})
	src = host4(99, 10, 2)
	for i := range 90 {
		b.icmp(50*s+time.Duration(i)*33*ms, src, dst, echo(false, false), 0, 56)
	}
	b.wantNot(Expect{Kind: "icmp-msg.burst", Subject: eps(src), Why: "30 a second, under 50"})

	// icmp-msg.unreachable: 500 host unreachable to one client in 5 s, found at both ends (and a
	// burst on the sender); the near miss sends 20.
	router, victim := host4(0, 0, 1), client(3)
	for i := range 500 {
		b.icmp(80*s+time.Duration(i)*10*ms, router, victim, 3, 1, 28)
	}
	b.want(Expect{Kind: "icmp-msg.unreachable", Subject: eps(router), From: dur(80 * s), To: dur(85 * s)})
	b.want(Expect{Kind: "icmp-msg.unreachable", Subject: eps(victim), From: dur(80 * s), To: dur(85 * s)})
	b.want(Expect{Kind: "icmp-msg.burst", Subject: eps(router), From: dur(80 * s), To: dur(85 * s), Cross: true})
	for i := range 20 {
		b.icmp(100*s+time.Duration(i)*250*ms, host4(0, 0, 6), client(38), 3, 1, 28)
	}
	b.wantNot(Expect{Kind: "icmp-msg.unreachable", Subject: eps(host4(0, 0, 6)), Why: "20 in 5 s, under 100"})
	b.wantNot(Expect{Kind: "icmp-msg.unreachable", Subject: eps(client(38)), Why: "20 in 5 s, under 100"})

	// icmp-msg.redirect: 20 redirects to 10 hosts; the near miss sends 2.
	src = host4(99, 11, 1)
	for i := range 20 {
		b.icmp(120*s+time.Duration(i)*s, src, client(i%10), 5, 1, 28)
	}
	b.want(Expect{Kind: "icmp-msg.redirect", Subject: eps(src), From: dur(120 * s), To: dur(140 * s)})
	src = host4(99, 11, 2)
	for i := range 2 {
		b.icmp(150*s+time.Duration(i)*s, src, client(i), 5, 1, 28)
	}
	b.wantNot(Expect{Kind: "icmp-msg.redirect", Subject: eps(src), Why: "2 redirects, under 5"})

	// icmp-msg.time-exceeded: 300 to one client in 10 s (a routing loop), found at both ends; a
	// traceroute's 10 from 10 routers is the near miss.
	router, victim = host4(0, 0, 7), client(4)
	for i := range 300 {
		b.icmp(170*s+time.Duration(i)*33*ms, router, victim, 11, 0, 28)
	}
	b.want(Expect{Kind: "icmp-msg.time-exceeded", Subject: eps(router), From: dur(170 * s), To: dur(180 * s)})
	b.want(Expect{Kind: "icmp-msg.time-exceeded", Subject: eps(victim), From: dur(170 * s), To: dur(180 * s)})
	for i := range 10 {
		b.icmp(200*s+time.Duration(i)*20*ms, host4(9, 0, byte(1+i)), client(39), 11, 0, 28)
	}
	b.wantNot(Expect{Kind: "icmp-msg.time-exceeded", Subject: eps(client(39)), Why: "a traceroute: 10 from 10 routers"})

	// icmp-msg.router-adv: two routers advertising on one link.
	r1, r2 := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::bad")
	for i := range 3 {
		b.routerAdv(220*s+time.Duration(i)*20*s, r1)
		b.routerAdv(225*s+time.Duration(i)*20*s, r2)
	}
	b.want(Expect{Kind: "icmp-msg.router-adv", Subject: eps(r1, r2), From: dur(220 * s), To: dur(265 * s)})
}

// healthFamily: resent segments, zero windows and duplicate ACKs, each with a near miss, in five
// minutes of background.
func healthFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	s, ms := time.Second, time.Millisecond

	// health.resent: 2,000 data segments, every tenth sent again 200 ms later; 1 % the near miss.
	resent := func(c, srv netip.Addr, port uint16, t0 time.Duration, every int) {
		k := b.conn(b.rand("resent"+c.String()), c, srv, port, 445)
		k.gap = 5 * ms
		t := k.open(t0)
		for i := range 2000 {
			t += 5 * ms
			seq := k.cseq
			k.seg(t, true, psh|ack, 1000)
			if i%2 == 1 {
				k.seg(t+k.rtt/2, false, ack, 0)
			}
			if i%every == every-1 { // sent again, later, with a new identification
				saved := k.cseq
				k.cseq = seq
				k.seg(t+200*ms, true, psh|ack, 1000)
				k.cseq = saved
			}
		}
		k.close(t + 300*ms)
	}
	resent(client(16), host4(0, 0, 39), 47000, 30*s, 10)
	b.want(Expect{Kind: "health.resent", Subject: eps(client(16), host4(0, 0, 39)), From: dur(30 * s), To: dur(41 * s)})
	resent(client(18), host4(0, 0, 41), 47001, 60*s, 100)
	b.wantNot(Expect{Kind: "health.resent", Subject: eps(client(18), host4(0, 0, 41)), Why: "1 % resent, under 5 %"})

	// health.zero-window: a client acknowledging with window 0 fifty times; twice the near miss.
	zero := func(c netip.Addr, port uint16, t0 time.Duration, n int) {
		k := b.conn(b.rand("zero"+c.String()), c, host4(0, 0, 44), port, 443)
		t := k.open(t0)
		for i := range 60 {
			t += 20 * ms
			k.seg(t, false, psh|ack, 1000)
			win := uint16(window)
			if i < n {
				win = 0
			}
			k.b.tcp(t+k.rtt/2, seg{src: k.c, dst: k.s, sp: k.cp, dp: k.sp, flags: ack, seq: k.cseq, ack: k.sseq, win: win})
		}
		k.close(t + 100*ms)
	}
	zero(client(19), 47100, 100*s, 50)
	b.want(Expect{Kind: "health.zero-window", Subject: eps(client(19), host4(0, 0, 44)), From: dur(100 * s), To: dur(102 * s)})
	zero(client(21), 47101, 120*s, 2)
	b.wantNot(Expect{Kind: "health.zero-window", Subject: eps(client(21), host4(0, 0, 44)), Why: "twice, under 10"})

	// health.dup-ack: ten losses, each followed by ten duplicate ACKs and the segment sent again;
	// one loss with three duplicates is the near miss.
	dup := func(c, srv netip.Addr, port uint16, t0 time.Duration, losses, dups int) {
		k := b.conn(b.rand("dup"+c.String()), c, srv, port, 445)
		t := k.open(t0)
		for range losses {
			t = k.exchange(t, 200, 20000)
			lost := k.sseq
			k.sseq += 1000 // this segment never arrives
			acked := k.cseq
			for range dups {
				t += 2 * ms
				k.seg(t, false, psh|ack, 1000)
				k.b.tcp(t+k.rtt/2, seg{src: k.c, dst: k.s, sp: k.cp, dp: k.sp, flags: ack, seq: acked, ack: lost, win: window})
			}
			end := k.sseq
			k.sseq = lost
			t += 5 * ms
			k.seg(t, false, psh|ack, 1000) // sent again: everything is now acknowledged
			k.sseq = end
			k.seg(t+k.rtt/2, true, ack, 0)
			t += k.rtt
		}
		k.close(t)
	}
	dup(client(24), host4(0, 0, 42), 47200, 150*s, 10, 10)
	b.want(Expect{Kind: "health.dup-ack", Subject: eps(client(24), host4(0, 0, 42)), From: dur(150 * s), To: dur(152 * s)})
	dup(client(25), host4(0, 0, 43), 47201, 180*s, 1, 3)
	b.wantNot(Expect{Kind: "health.dup-ack", Subject: eps(client(25), host4(0, 0, 43)), Why: "3: one fast retransmit"})
}
