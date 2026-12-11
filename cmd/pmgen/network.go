package main

import (
	"math"
	"math/rand/v2"
	"net/netip"
)

// network is the -network traffic model (D76): clients grouped in subnets talk mostly to a few
// servers, with some host-to-host traffic inside subnets, a scan or two and background noise.
// Like a real network, each host keeps to a few partners: its subnet's DNS and file server, two
// web servers and one or two neighbours; only the scanners touch many hosts. Every choice comes
// from the generator's random source, so a seed gives the same capture.
type network struct {
	r        *rand.Rand
	servers  []server
	clients  []client
	busy     []int // clients in order of how busy they are
	external []outsider
	scans    []scan
}

type server struct {
	v4, v6 netip.Addr
	kind   int // dnsServer, webServer or fileServer
}

const (
	dnsServer = iota
	webServer
	fileServer
)

type client struct {
	addr      netip.Addr
	dns, file int    // its subnet's servers
	web       [2]int // the web servers it uses
	peers     []int  // clients in its subnet it talks to directly
}

// outsider is a host outside the network sending noise to a few clients.
type outsider struct {
	addr    netip.Addr
	targets []int
	port    uint16
}

// scan is one host touching many: it sweeps its targets in order, now and then answered.
type scan struct {
	src     netip.Addr
	targets []netip.Addr
	next    int
	sport   uint16
}

// Shares of IP packets per kind of traffic.
const (
	shareServer = 0.72
	shareLocal  = 0.13
	shareScan   = 0.05 // the rest is noise
)

// newNetwork lays out hosts endpoints: a few servers in 10.0.0.0/24 (and fd00::/64), the rest
// clients in subnets of 20 to 60, each subnet IPv6 (fd00:0:0:j::/64) with probability ipv6 and
// otherwise IPv4 (10.x.y.0/24); the first subnet is always IPv4. About one host in 25 more lies
// outside (203.0.113.0/24, then 198.51.100.0/24 on) and sends noise.
func newNetwork(r *rand.Rand, hosts int, ipv6 float64) *network {
	n := &network{r: r}
	nServers := 3 + hosts/150
	var of [3][]int // servers by kind
	for i := range nServers {
		n.servers = append(n.servers, server{
			v4:   netip.AddrFrom4([4]byte{10, 0, 0, byte(10 + i)}),
			v6:   netip.AddrFrom16([16]byte{0xfd, 15: byte(10 + i)}),
			kind: i % 3,
		})
		of[i%3] = append(of[i%3], i)
	}
	zipf := func(k int) int { return int(float64(k) * math.Pow(r.Float64(), 2.5)) }
	for j, left := 0, hosts-nServers; left > 0; j++ {
		size := min(left, 20+r.IntN(41))
		v6 := j > 0 && r.Float64() < ipv6
		first := len(n.clients)
		for k := range size {
			c := client{
				dns:  of[dnsServer][j%len(of[dnsServer])],
				file: of[fileServer][j%len(of[fileServer])],
				web:  [2]int{of[webServer][zipf(len(of[webServer]))], of[webServer][zipf(len(of[webServer]))]},
			}
			if v6 {
				c.addr = netip.AddrFrom16([16]byte{0xfd, 6: byte((j + 1) >> 8), 7: byte(j + 1), 15: byte(k + 2)})
			} else {
				c.addr = netip.AddrFrom4([4]byte{10, byte(1 + j>>8), byte(j), byte(k + 2)})
			}
			if size > 1 {
				for range 1 + r.IntN(2) {
					p := first + r.IntN(size-1)
					if p >= first+k {
						p++ // anyone but itself
					}
					c.peers = append(c.peers, p)
				}
			}
			n.clients = append(n.clients, c)
		}
		left -= size
	}
	n.busy = r.Perm(len(n.clients)) // busy clients spread over the subnets
	for i := range max(2, hosts/25) {
		o := outsider{addr: netip.AddrFrom4([4]byte{203, 0, 113, byte(1 + i)}), port: uint16(1024 + r.IntN(64000))}
		if i >= 250 {
			o.addr = netip.AddrFrom4([4]byte{198, 51, byte(99 + i/250), byte(1 + i%250)})
		}
		for range 1 + r.IntN(3) {
			o.targets = append(o.targets, r.IntN(len(n.clients)))
		}
		n.external = append(n.external, o)
	}
	var v4 []netip.Addr
	for _, c := range n.clients {
		if c.addr.Is4() {
			v4 = append(v4, c.addr)
		}
	}
	for s := range 1 + min(1, hosts/300) {
		sc := scan{src: v4[r.IntN(len(v4))], sport: uint16(40000 + s)}
		for _, i := range r.Perm(len(v4))[:min(len(v4), 256)] {
			if v4[i] != sc.src {
				sc.targets = append(sc.targets, v4[i])
			}
		}
		n.scans = append(n.scans, sc)
	}
	return n
}

// next is the flow of the next IP packet, src the side that sends it.
func (n *network) next() genFlow {
	r := n.r
	ci := n.busy[int(float64(len(n.clients))*math.Pow(r.Float64(), 2.5))]
	c := &n.clients[ci]
	switch roll := r.Float64(); {
	case roll < shareServer:
		si, f := c.web[r.IntN(2)], genFlow{proto: 6, dport: 443}
		switch k := r.Float64(); {
		case k < 0.3:
			si, f.proto, f.dport = c.dns, 17, 53
		case k > 0.85:
			si, f.dport = c.file, 445
		case r.IntN(5) == 0:
			f.dport = 80
		}
		f.src, f.dst = c.addr, n.servers[si].v4
		if c.addr.Is6() {
			f.dst = n.servers[si].v6
		}
		f.sport = uint16(49152 + (ci*7+si*13+r.IntN(3))%16000)
		if r.Float64() < 0.55 { // the answer
			f.src, f.dst, f.sport, f.dport = f.dst, f.src, f.dport, f.sport
		}
		return f
	case roll < shareServer+shareLocal && len(c.peers) > 0:
		p := n.clients[c.peers[r.IntN(len(c.peers))]]
		f := genFlow{src: c.addr, dst: p.addr, proto: 6, sport: uint16(49152 + ci%16000)}
		switch f.dport = []uint16{22, 445, 3389, 5353}[ci%4]; {
		case f.dport == 5353:
			f.proto, f.sport = 17, 5353
		case r.IntN(2) == 0:
			f.src, f.dst, f.sport, f.dport = f.dst, f.src, f.dport, f.sport
		}
		return f
	case roll >= shareServer+shareLocal && roll < shareServer+shareLocal+shareScan:
		sc := &n.scans[r.IntN(len(n.scans))]
		f := genFlow{src: sc.src, dst: sc.targets[sc.next], proto: 6, sport: sc.sport}
		f.dport = []uint16{22, 80, 443, 445, 3389}[r.IntN(5)]
		sc.next = (sc.next + 1) % len(sc.targets)
		if r.Float64() < 0.3 { // a target answers
			f.src, f.dst, f.sport, f.dport = f.dst, f.src, f.dport, f.sport
		}
		return f
	}
	return n.noise()
}

// noise is a host outside talking to one of its few clients: pings and stray datagrams. The
// outside hosts are IPv4, so an IPv6 client is pinged by its DNS server instead.
func (n *network) noise() genFlow {
	r := n.r
	o := n.external[r.IntN(len(n.external))]
	c := n.clients[o.targets[r.IntN(len(o.targets))]]
	if c.addr.Is6() {
		return genFlow{src: n.servers[c.dns].v6, dst: c.addr, proto: 58}
	}
	f := genFlow{src: o.addr, dst: c.addr, proto: 1}
	if r.IntN(2) == 0 {
		f.proto, f.sport, f.dport = 17, o.port, o.port
	}
	if r.IntN(2) == 0 {
		f.src, f.dst = f.dst, f.src
	}
	return f
}
