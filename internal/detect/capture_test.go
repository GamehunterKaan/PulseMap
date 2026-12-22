package detect

import (
	"math"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// rawPacket is one packet of a capture a test writes: its time in nanoseconds since 1970 and its frame.
type rawPacket struct {
	at   int64
	data []byte
}

// ipv4 is an Ethernet frame holding l4 from src to dst with payload bytes of zeros.
func ipv4(src, dst string, l4 gopacket.SerializableLayer, payload int) []byte {
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4()}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	switch x := l4.(type) {
	case *layers.TCP:
		ip.Protocol = layers.IPProtocolTCP
		x.SetNetworkLayerForChecksum(ip)
	case *layers.UDP:
		ip.Protocol = layers.IPProtocolUDP
		x.SetNetworkLayerForChecksum(ip)
	case *layers.ICMPv4:
		ip.Protocol = layers.IPProtocolICMPv4
	}
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, l4, gopacket.Payload(make([]byte, payload))); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// openPackets writes ps to a pcapng, whose times are 64-bit, and indexes it.
func openPackets(t *testing.T, ps []rawPacket) *engine.Capture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "x.pcapng")
	fh, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	w, err := pcapgo.NewNgWriter(fh, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(0, p.at), CaptureLength: len(p.data), Length: len(p.data)}, p.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	c, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.Wait()
	return c
}

// Packets at 1970 and at the end of what 64-bit nanoseconds hold (the year 2262): detection still
// ends done, its spans in order (#67).
func TestTimesNearTheLimit(t *testing.T) {
	for _, before := range []int64{10e9, 1000} { // the messages end 10 s and 1 µs before the limit
		ps := []rawPacket{{0, ipv4("10.1.0.1", "10.0.0.1", &layers.UDP{SrcPort: 5000, DstPort: 6000}, 20)}}
		for i := range int64(200) {
			ps = append(ps, rawPacket{math.MaxInt64 - before - (199-i)*1e6, ipv4("10.1.0.1", "10.0.0.1", &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(11, 0)}, 20)})
		}
		c := openPackets(t, ps)
		if _, n := bucketsOf(c.Span()); n > maxBuckets {
			t.Fatalf("%d buckets: not running detection, which would ask for %d GB", n, 5*8*n>>30)
		}
		ch := make(chan struct{}, 1)
		Start(c, Config{}, signal(ch))
		if st := waitFinal(t, c, ch); st.Phase != engine.FindingsDone {
			t.Fatalf("%d ns before the limit: phase %d, err %v", before, st.Phase, st.Err)
		}
		list, _, _ := c.Findings()
		found := false
		for _, f := range list {
			found = found || f.Kind.String() == "icmp-msg.time-exceeded"
		}
		if !found {
			t.Errorf("%d ns before the limit: no icmp-msg.time-exceeded among %d findings", before, len(list))
		}
	}
}

// A window that would end past the limit ends at it, and none is empty (#67).
func TestSpanAtTheLimit(t *testing.T) {
	const limit = time.Duration(math.MaxInt64)
	for _, w := range []engine.Window{span(0, limit), span(limit, limit)} {
		if w.End <= w.Start {
			t.Errorf("empty window %d to %d", w.Start, w.End)
		}
	}
	c := newWinCounter(-limit, time.Minute, 1) // a first packet at the limit, an earlier one at 1970
	c.add(0, -limit)
	if w := c.window(c.st[0].peakAt); w.Start != -limit || w.End <= w.Start {
		t.Errorf("window %d to %d", w.Start, w.End)
	}
}
