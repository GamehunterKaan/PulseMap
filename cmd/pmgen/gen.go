package main

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
)

// options shape a generated capture. The same options and seed always give the same bytes.
type options struct {
	Packets   int
	Hosts     int
	Seed      uint64
	Rate      float64 // mean packets per second
	IPv6      float64 // share of IP packets that are IPv6
	NonIP     float64 // share of frames that are ARP
	Malformed float64 // share of frames that are damaged on purpose
}

// manifest is the truth about a generated capture; engine tests compare against it.
type manifest struct {
	Frames        int64            `json:"frames"`
	IP            int64            `json:"ip"`
	NonIP         int64            `json:"nonIP"`
	TCP           int64            `json:"tcp"`
	UDP           int64            `json:"udp"`
	ICMP          int64            `json:"icmp"`
	Malformed     map[string]int64 `json:"malformed"`
	Endpoints     int              `json:"endpoints"`
	Conversations int              `json:"conversations"`
	Bytes         int64            `json:"bytes"` // wire bytes of IP packets
	FirstNs       int64            `json:"firstNs"`
	LastNs        int64            `json:"lastNs"`
}

type packetWriter interface {
	WritePacket(ci gopacket.CaptureInfo, data []byte) error
}

var epoch = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// generate writes Ethernet frames to w and returns what it wrote.
func generate(w packetWriter, o options) (manifest, error) {
	r := rand.New(rand.NewPCG(o.Seed, 0x9e3779b97f4a7c15))
	m := manifest{Malformed: map[string]int64{}}
	hosts4 := make([]netip.Addr, o.Hosts)
	hosts6 := make([]netip.Addr, o.Hosts)
	for i := range hosts4 {
		hosts4[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		hosts6[i] = netip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
	}
	endpoints := map[netip.Addr]bool{}
	convs := map[[2]netip.Addr]bool{}
	// Zipf-like: a few busy hosts, a long tail.
	pick := func() int { return int(math.Floor(float64(o.Hosts) * math.Pow(r.Float64(), 2.5))) }
	ts := epoch
	buf := make([]byte, 0, 1600)
	for i := 0; i < o.Packets; i++ {
		ts = ts.Add(time.Duration(r.ExpFloat64() / o.Rate * float64(time.Second)))
		a, b := pick(), pick()
		if a == b {
			b = (b + 1) % o.Hosts
		}
		buf = buf[:0]
		var frame []byte
		switch roll := r.Float64(); {
		case roll < o.NonIP:
			frame = arp(buf)
			m.NonIP++
		case roll < o.NonIP+o.Malformed:
			var kind string
			frame, kind = damaged(buf, r, hosts4[a], hosts4[b])
			m.Malformed[kind]++
		default:
			src, dst := hosts4[a], hosts4[b]
			if r.Float64() < o.IPv6 {
				src, dst = hosts6[a], hosts6[b]
			}
			var proto byte
			switch p := r.Float64(); {
			case p < 0.65:
				proto = 6
				m.TCP++
			case p < 0.92:
				proto = 17
				m.UDP++
			default:
				proto = 1
				if src.Is6() {
					proto = 58
				}
				m.ICMP++
			}
			frame = ipPacket(buf, src, dst, proto, uint16(1024+r.IntN(60000)), []uint16{443, 53, 80, 22, 8080}[r.IntN(5)], r.IntN(1200))
			m.IP++
			m.Bytes += int64(len(frame))
			endpoints[src], endpoints[dst] = true, true
			convs[[2]netip.Addr{min4(src, dst), max4(src, dst)}] = true
			if m.IP == 1 {
				m.FirstNs = ts.UnixNano()
			}
			m.LastNs = ts.UnixNano()
		}
		m.Frames++
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(frame), Length: len(frame), InterfaceIndex: 0}, frame); err != nil {
			return m, err
		}
	}
	m.Endpoints, m.Conversations = len(endpoints), len(convs)
	return m, nil
}

func min4(a, b netip.Addr) netip.Addr {
	if a.Less(b) {
		return a
	}
	return b
}

func max4(a, b netip.Addr) netip.Addr {
	if a.Less(b) {
		return b
	}
	return a
}

func ethernet(buf []byte, ethType uint16) []byte {
	buf = append(buf, 0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2)
	return binary.BigEndian.AppendUint16(buf, ethType)
}

func arp(buf []byte) []byte {
	buf = ethernet(buf, 0x0806)
	return append(buf, make([]byte, 28)...)
}

// ipPacket builds Ethernet + IPv4/IPv6 + a TCP, UDP or ICMP header + payload zeros.
func ipPacket(buf []byte, src, dst netip.Addr, proto byte, sport, dport uint16, payload int) []byte {
	var l4 []byte
	switch proto {
	case 6:
		l4 = make([]byte, 20)
		l4[12] = 5 << 4
	case 17:
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[4:6], uint16(8+payload))
	default:
		l4 = make([]byte, 8)
		l4[0] = 8
	}
	if proto == 6 || proto == 17 {
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
	}
	body := append(l4, make([]byte, payload)...)
	if src.Is4() {
		buf = ethernet(buf, 0x0800)
		h := make([]byte, 20)
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:4], uint16(20+len(body)))
		h[8], h[9] = 64, proto
		s, d := src.As4(), dst.As4()
		copy(h[12:16], s[:])
		copy(h[16:20], d[:])
		return append(append(buf, h...), body...)
	}
	buf = ethernet(buf, 0x86dd)
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(body)))
	h[6], h[7] = proto, 64
	s, d := src.As16(), dst.As16()
	copy(h[8:24], s[:])
	copy(h[24:40], d[:])
	return append(append(buf, h...), body...)
}

// damaged returns a frame the engine must count as malformed, and the kind it must report.
func damaged(buf []byte, r *rand.Rand, src, dst netip.Addr) ([]byte, string) {
	full := ipPacket(buf, src, dst, 6, 40000, 443, 0)
	switch r.IntN(3) {
	case 0: // IPv4 header cut short
		return full[:14+12], "truncated-ip"
	case 1: // IHL below the minimum
		full[14] = 0x43
		return full, "bad-ip-header"
	default: // TCP header cut short
		return full[:14+20+8], "truncated-transport"
	}
}
