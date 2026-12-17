package cases

import (
	"slices"
	"time"
)

// The context kinds describe a whole capture, so each has a capture of its own; a near miss
// that can't share it has a ".near" family.

// gapFamily: a 90 s silence at 200 s; a 20 s one at 330 s is the near miss.
func gapFamily(b *builder) {
	b.background(7*time.Minute, 60, 2)
	s := time.Second
	b.want(Expect{Kind: "context.gap"})
	b.post = func(p []Packet) []Packet {
		p = slices.DeleteFunc(p, func(x Packet) bool {
			return (x.At >= 200*s && x.At < 290*s) || (x.At >= 330*s && x.At < 350*s)
		})
		// The silence runs from the last packet before it to the first after.
		i, _ := slices.BinarySearchFunc(p, 200*s, func(x Packet, t time.Duration) int { return int(min(max(x.At-t, -1), 1)) })
		b.c.Findings[0].From, b.c.Findings[0].To = dur(p[i-1].At), dur(p[i].At)
		return p
	}
	b.wantNot(Expect{Kind: "context.gap", From: dur(330 * s), To: dur(350 * s), Why: "a 20 s silence, under 60"})
}

// oneWayFamily: only what the clients sent.
func oneWayFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	b.post = func(p []Packet) []Packet {
		return slices.DeleteFunc(p, func(x Packet) bool { return x.Data[26] == 10 && x.Data[27] == 0 && x.Data[28] == 0 }) // from 10.0.0.x
	}
	b.want(Expect{Kind: "context.one-way"})
}

// oneWayNearFamily: the ordinary background, every connection answered.
func oneWayNearFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	b.wantNot(Expect{Kind: "context.one-way", Why: "every connection answered"})
}

// outOfOrderFamily: one packet in every per1000 (out of 1,000) written 50 ms early, in file order.
func outOfOrderFamily(per1000 int, positive bool) func(b *builder) {
	return func(b *builder) {
		b.background(5*time.Minute, 60, 2)
		r := b.rand("out-of-order")
		b.post = func(p []Packet) []Packet {
			for i := 1; i < len(p); i++ {
				if r.IntN(1000) < per1000 {
					p[i].At = max(p[i].At-50*time.Millisecond, 0)
				}
			}
			return p
		}
		if positive {
			b.want(Expect{Kind: "context.out-of-order"})
			return
		}
		b.wantNot(Expect{Kind: "context.out-of-order", Why: "0.1 % of packets, under 1 %"})
	}
}

// repeatsFamily: every packet written twice, 10 µs apart (a capture taken at two points).
func repeatsFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	b.post = func(p []Packet) []Packet {
		out := make([]Packet, 0, 2*len(p))
		for _, x := range p {
			y := x
			y.At += 10 * time.Microsecond
			out = append(out, x, y)
		}
		return out
	}
	b.want(Expect{Kind: "context.repeats"})
}

// repeatsNearFamily: 1 % of data segments sent again 200 ms later, as real retransmissions.
func repeatsNearFamily(b *builder) {
	b.background(5*time.Minute, 60, 2)
	r := b.rand("repeats.near")
	var again []Packet
	b.post = func(p []Packet) []Packet {
		for _, x := range p {
			if x.Wire > 200 && x.Data[23] == 6 && r.IntN(100) == 0 {
				y := x
				y.Data = slices.Clone(x.Data)
				y.Data[18]++ // a new IPv4 identification: a retransmission, not a copy
				y.At += 200 * time.Millisecond
				again = append(again, y)
			}
		}
		p = append(p, again...)
		slices.SortStableFunc(p, func(x, y Packet) int { return int(min(max(x.At-y.At, -1), 1)) })
		return p
	}
	b.wantNot(Expect{Kind: "context.repeats", Why: "1 % of segments resent after 200 ms: real retransmissions"})
}

// tableFullFamily: one client's answered UDP requests on n flows, at random spacing, opened with
// the caps at 1,000: 2,000 flows fill the flow table, exactly 1,000 don't.
func tableFullFamily(n int) func(b *builder) {
	return func(b *builder) {
		b.c.TableCap = 1000
		r, c, srv := b.rand("table-full"), client(0), host4(0, 0, 50)
		at := time.Duration(0)
		for i := range n {
			at += time.Duration(5+r.IntN(90)) * time.Millisecond
			b.udp(at, c, srv, uint16(20000+i), 5000, 60)
			b.udp(at+time.Duration(1+r.IntN(3))*time.Millisecond, srv, c, 5000, uint16(20000+i), 200)
		}
		if n > b.c.TableCap {
			b.want(Expect{Kind: "context.table-full"})
			return
		}
		b.wantNot(Expect{Kind: "context.table-full", Why: "exactly as many flows as the cap"})
	}
}
