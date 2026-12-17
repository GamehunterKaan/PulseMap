package cases

import (
	"math/rand/v2"
	"net/netip"
	"time"
)

// session is a whole short connection: handshake, one exchange, close. It returns its end.
func (b *builder) session(r *rand.Rand, at time.Duration, c, s netip.Addr, cp, sp uint16, req, rep int) time.Duration {
	k := b.conn(r, c, s, cp, sp)
	return k.close(k.exchange(k.open(at), req, rep))
}

// outside is the n-th address in 198.18.0.0/15 (spoofed and outside sources).
func outside(n int) netip.Addr {
	return netip.AddrFrom4([4]byte{198, 18 + byte(n>>16&1), byte(n >> 8), byte(n)})
}

// connFamily: a SYN flood, half-open, failed and reset-heavy services and repeated short
// connections, each with a near miss, in five minutes of background.
func connFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	s, ms := time.Second, time.Millisecond

	// conn.syn-flood: 2,000 spoofed sources, one SYN each, 500 a second for 4 s; 30 % answered,
	// never completed. A load spike of completed connections is the near miss.
	{
		r, dst := b.rand("conn.syn-flood"), host4(0, 0, 20)
		t0 := 60 * s
		for i := range 2000 {
			at := t0 + time.Duration(i)*2*ms
			a := silent
			if i%10 < 3 {
				a = accepted
			}
			src, sp, seq := outside(i+1), uint16(1024+r.IntN(60000)), r.Uint32()
			b.tcp(at, seg{src: src, dst: dst, sp: sp, dp: 80, flags: syn, seq: seq, win: 1024})
			if a == accepted {
				b.tcp(at+ms, seg{src: dst, dst: src, sp: 80, dp: sp, flags: syn | ack, seq: r.Uint32(), ack: seq + 1, win: window})
			}
		}
		b.want(Expect{Kind: "conn.syn-flood", Subject: eps(dst), From: dur(t0), To: dur(t0 + 4*s)})
		dst, t0 = host4(0, 0, 21), 150*s
		for i := range 1200 {
			c := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
			b.session(r, t0+time.Duration(i)*4*s/1200, c, dst, uint16(50000+i%1000), 443, 200, 800)
		}
		b.wantNot(Expect{Kind: "conn.syn-flood", Subject: eps(dst), Why: "300 new connections a second for 4 s, every handshake completed"})
		// The flood and this load both spike the capture and TCP: one finding each, two spans.
		b.want(Expect{Kind: "spike.capture", From: dur(60 * s), To: dur(t0 + 4*s), Cross: true})
		b.want(Expect{Kind: "spike.protocol", Proto: "tcp", From: dur(60 * s), To: dur(t0 + 4*s), Cross: true})
	}

	// conn.half-open: 40 connections answered and left in 20 s; the near miss leaves 5 of 50.
	{
		r := b.rand("conn.half-open")
		halfOpen := func(src, dst netip.Addr, t0 time.Duration, total, left int) {
			for i := range total {
				at := t0 + time.Duration(i)*20*s/time.Duration(total)
				k := b.conn(r, src, dst, uint16(42000+i), 22)
				if i < left {
					k.seg(at, true, syn, 0)
					k.seg(at+k.rtt/2, false, syn|ack, 0)
					continue
				}
				k.close(k.exchange(k.open(at), 300, 600))
			}
		}
		halfOpen(host4(99, 6, 1), host4(0, 0, 22), 90*s, 40, 40)
		b.want(Expect{Kind: "conn.half-open", Subject: eps(host4(0, 0, 22)), From: dur(90 * s), To: dur(110 * s)})
		halfOpen(host4(99, 6, 2), host4(0, 0, 28), 200*s, 50, 5)
		b.wantNot(Expect{Kind: "conn.half-open", Subject: eps(host4(0, 0, 28)), Why: "5 half-open among 50 complete"})
	}

	// conn.failed: a service that is down (30 clients, 3 SYNs each, all refused); the near miss
	// refuses 4 of 204.
	{
		r, dst := b.rand("conn.failed"), host4(0, 0, 23)
		t0 := 120 * s
		for i := range 30 {
			c := host4(0, 3, byte(2+i))
			for j := range 3 {
				b.probe(r, t0+time.Duration(i*3+j)*100*ms, c, dst, uint16(43000+j), 8080, syn, refused)
			}
		}
		b.want(Expect{Kind: "conn.failed", Subject: eps(dst), From: dur(t0), To: dur(t0 + 9*s)})
		dst, t0 = host4(0, 0, 24), 30*s
		for i := range 204 {
			at, c := t0+time.Duration(i)*time.Second, client(i%60)
			if i%51 == 50 {
				b.probe(r, at, c, dst, uint16(44000+i), 8080, syn, refused)
				continue
			}
			b.session(r, at, c, dst, uint16(44000+i), 8080, 200, 400)
		}
		b.wantNot(Expect{Kind: "conn.failed", Subject: eps(dst), Why: "4 of 204 attempts refused"})
	}

	// conn.resets: a server ending 40 of 50 connections with RST; the near miss 5 of 50.
	{
		r := b.rand("conn.resets")
		resets := func(dst netip.Addr, t0 time.Duration, n int, port0 int) {
			for i := range 50 {
				k := b.conn(r, client(i), dst, uint16(port0+i), 443)
				t := k.exchange(k.open(t0+time.Duration(i)*2*s), 300, 3000)
				if i < n {
					k.seg(t, false, rst|ack, 0)
					continue
				}
				k.close(t)
			}
		}
		resets(host4(0, 0, 25), 20*s, 40, 45000)
		b.want(Expect{Kind: "conn.resets", Subject: eps(host4(0, 0, 25)), From: dur(20 * s), To: dur(120 * s)})
		resets(host4(0, 0, 26), 20*s, 5, 45100)
		b.wantNot(Expect{Kind: "conn.resets", Subject: eps(host4(0, 0, 26)), Why: "5 of 50 connections reset"})
	}

	// conn.repeated: 200 connections of 10 packets and about 1.2 KB from one source to one
	// service over 100 s, spaced unevenly (no beacon); the near miss makes 30.
	{
		r, dst := b.rand("conn.repeated"), host4(0, 0, 27)
		repeated := func(src netip.Addr, t0 time.Duration, n int, port0 int) {
			at := t0
			for i := range n {
				b.session(r, at, src, dst, uint16(port0+i), 22, 250, 330)
				at += time.Duration(100+r.IntN(800)) * ms
			}
		}
		repeated(host4(99, 7, 1), 160*s, 200, 46000)
		b.want(Expect{Kind: "conn.repeated", Subject: eps(host4(99, 7, 1), dst), From: dur(160 * s), To: dur(260 * s)})
		repeated(host4(99, 7, 2), 40*s, 30, 47000)
		b.wantNot(Expect{Kind: "conn.repeated", Subject: eps(host4(99, 7, 2), dst), Why: "30 connections, under 50"})
	}
}
