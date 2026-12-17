package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// TestRoundTrip: what pmgen writes, the engine reads back exactly as the manifest says.
func TestRoundTrip(t *testing.T) {
	for _, flows := range []int{0, 40} {
		o := options{Packets: 2000, Hosts: 30, Seed: 7, Rate: 1000, IPv6: 0.3, NonIP: 0.03, Malformed: 0.05, Flows: flows}
		for _, ext := range []string{".pcap", ".pcapng"} {
			roundTrip(t, o, ext)
		}
	}
	o := options{Packets: 3000, Hosts: 120, Seed: 9, Rate: 500, IPv6: 0.3, NonIP: 0.02, Malformed: 0.03, Network: true}
	for _, ext := range []string{".pcap", ".pcapng"} {
		roundTrip(t, o, ext)
	}
}

// With a snap length the frames are cut, and the engine still counts each packet's wire bytes.
func TestRoundTripSnap(t *testing.T) {
	o := options{Packets: 3000, Hosts: 120, Seed: 9, Rate: 500, IPv6: 0.3, NonIP: 0.02, Network: true, Snap: 96}
	roundTrip(t, o, ".pcapng")
	path := filepath.Join(t.TempDir(), "gen.pcapng")
	m, err := write(path, o)
	if err != nil {
		t.Fatal(err)
	}
	c, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	var bytes int64
	for _, b := range c.Filter(nil).Activity(c.Span(), 1) {
		bytes += b.Bytes
	}
	if bytes != m.Bytes {
		t.Errorf("bytes = %d, want %d", bytes, m.Bytes)
	}
}

func roundTrip(t *testing.T, o options, ext string) {
	{
		t.Run(fmt.Sprintf("%s flows=%d network=%v", ext, o.Flows, o.Network), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gen"+ext)
			m, err := write(path, o)
			if err != nil {
				t.Fatal(err)
			}
			c, err := engine.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.Wait()
			s := c.Stats()
			if s.Frames != m.Frames || s.IP != m.IP || s.NonIP != m.NonIP {
				t.Errorf("stats %+v, manifest %+v", s, m)
			}
			var malformed int64
			for _, n := range m.Malformed {
				malformed += n
			}
			if s.MalformedTotal() != malformed {
				t.Errorf("malformed = %d, want %d", s.MalformedTotal(), malformed)
			}
			if len(c.Endpoints()) != m.Endpoints || len(c.Conversations()) != m.Conversations {
				t.Errorf("endpoints/conversations = %d/%d, want %d/%d", len(c.Endpoints()), len(c.Conversations()), m.Endpoints, m.Conversations)
			}
			if len(c.Flows()) != m.Flows {
				t.Errorf("flows = %d, want %d", len(c.Flows()), m.Flows)
			}
			if c.Start().UnixNano() != m.FirstNs {
				t.Errorf("start = %d, want %d", c.Start().UnixNano(), m.FirstNs)
			}
			if last := c.Start().Add(c.Span().End - 1).UnixNano(); last != m.LastNs {
				t.Errorf("last packet = %d, want %d", last, m.LastNs)
			}
		})
	}
}

func TestDeterministic(t *testing.T) {
	for _, network := range []bool{false, true} {
		o := options{Packets: 300, Hosts: 10, Seed: 3, Rate: 100, IPv6: 0.5, NonIP: 0.1, Malformed: 0.1, Network: network}
		dir := t.TempDir()
		a, b := filepath.Join(dir, "a.pcapng"), filepath.Join(dir, "b.pcapng")
		if _, err := write(a, o); err != nil {
			t.Fatal(err)
		}
		if _, err := write(b, o); err != nil {
			t.Fatal(err)
		}
		ba, _ := os.ReadFile(a)
		bb, _ := os.ReadFile(b)
		if !bytes.Equal(ba, bb) {
			t.Fatalf("network=%v: same options gave different bytes", network)
		}
	}
}

// The -network mode looks like a network (D76): about -hosts endpoints, most traffic to and from
// the servers, most hosts with at most 10 partners, and a scanner touching hundreds.
func TestNetworkShape(t *testing.T) {
	const hosts = 480
	path := filepath.Join(t.TempDir(), "net.pcapng")
	if _, err := write(path, options{Packets: 50000, Hosts: hosts, Seed: 1, Rate: 1000, IPv6: 0.2, Network: true}); err != nil {
		t.Fatal(err)
	}
	c, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	eps, convs := c.Endpoints(), c.Conversations()
	if len(eps) < hosts || len(eps) > hosts*11/10 {
		t.Fatalf("%d endpoints for -hosts %d", len(eps), hosts)
	}
	servers := netip.MustParsePrefix("10.0.0.0/24")
	servers6 := netip.MustParsePrefix("fd00::/64")
	isServer := func(id engine.EndpointID) bool {
		a := eps[id].Addr
		return servers.Contains(a) || servers6.Contains(a)
	}
	var toServers, all int64
	for _, a := range c.ConversationActivity(c.Span()) {
		all += a.Packets
		if cv := convs[a.Conv]; isServer(cv.A) || isServer(cv.B) {
			toServers += a.Packets
		}
	}
	if toServers*2 < all {
		t.Errorf("%d of %d packets to or from servers, want most", toServers, all)
	}
	degree := make([]int, len(eps))
	for _, cv := range convs {
		degree[cv.A]++
		degree[cv.B]++
	}
	few, most := 0, 0
	for id, d := range degree {
		if !isServer(engine.EndpointID(id)) && d <= 10 {
			few++
		}
		most = max(most, d)
	}
	if few*10 < len(eps)*8 || most < 200 {
		t.Errorf("%d of %d endpoints have at most 10 partners (want 80%%), the most has %d (want a scanner, 200+)", few, len(eps), most)
	}
}

// TestTCPHealthClean: the random and network modes' TCP carries a running sequence each way,
// acknowledging the other, with ACK set and an open window, so the engine counts no resent
// segments, zero windows or duplicate ACKs, and no flags-less packets.
func TestTCPHealthClean(t *testing.T) {
	for _, o := range []options{
		{Packets: 20000, Hosts: 200, Seed: 1, Rate: 1000, IPv6: 0.2, Network: true},
		{Packets: 20000, Hosts: 200, Seed: 2, Rate: 1000, Flows: 300},
	} {
		path := filepath.Join(t.TempDir(), "tcp.pcapng")
		if _, err := write(path, o); err != nil {
			t.Fatal(err)
		}
		c, err := engine.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		c.Wait()
		var bad engine.Health
		tcp := 0
		for i, ff := range c.FlowFacts() {
			if c.Flows()[i].IPProto != 6 {
				continue
			}
			tcp++
			for d := range 2 {
				h := ff.Health[d]
				bad.Resent += h.Resent
				bad.ZeroWindow += h.ZeroWindow
				bad.DupACK += h.DupACK
				if ff.Dir[d].Seen&engine.SeenNull != 0 {
					t.Errorf("network %v: a TCP packet without flags", o.Network)
				}
			}
		}
		c.Close()
		if tcp == 0 || bad != (engine.Health{}) {
			t.Errorf("network %v: %d TCP flows, health %+v", o.Network, tcp, bad)
		}
	}
}
