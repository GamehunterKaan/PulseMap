package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"testing"
	"time"
)

// manifest mirrors the JSON pmgen writes next to each test capture.
type manifest struct {
	Frames, IP, NonIP, TCP, UDP, ICMP int64
	Malformed                         map[string]int64
	Endpoints, Conversations, Flows   int // Flows: 0 in manifests written before flows existed
	Bytes, FirstNs, LastNs            int64
}

func openTestdata(t *testing.T, name string) (*Capture, manifest) {
	t.Helper()
	path := "../../testdata/" + name
	var m manifest
	b, err := os.ReadFile(path + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	c, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.Wait()
	return c, m
}

func TestCapturesMatchManifest(t *testing.T) {
	for _, name := range []string{"small.pcap", "small.pcapng", "malformed.pcap", "flows.pcapng"} {
		t.Run(name, func(t *testing.T) {
			c, m := openTestdata(t, name)
			p := c.Progress()
			if !p.Done || p.Err != nil || p.BytesRead != p.TotalBytes {
				t.Fatalf("progress = %+v, want done, no error, all bytes read", p)
			}
			s := c.Stats()
			if s.Frames != m.Frames || s.IP != m.IP || s.NonIP != m.NonIP || s.Damaged {
				t.Errorf("stats = %+v, want frames %d, ip %d, nonIP %d", s, m.Frames, m.IP, m.NonIP)
			}
			for k := Malformed(1); k < numMalformed; k++ {
				if s.Malformed[k] != m.Malformed[k.String()] {
					t.Errorf("malformed %s = %d, want %d", k, s.Malformed[k], m.Malformed[k.String()])
				}
			}
			if got := len(c.Endpoints()); got != m.Endpoints {
				t.Errorf("endpoints = %d, want %d", got, m.Endpoints)
			}
			if got := len(c.Conversations()); got != m.Conversations {
				t.Errorf("conversations = %d, want %d", got, m.Conversations)
			}
			if got := len(c.Flows()); m.Flows > 0 && got != m.Flows {
				t.Errorf("flows = %d, want %d", got, m.Flows)
			}
			if got := c.Start().UnixNano(); got != m.FirstNs {
				t.Errorf("start = %d, want %d", got, m.FirstNs)
			}
			span := c.Span()
			if span.Start != 0 || span.End != time.Duration(m.LastNs-m.FirstNs)+1 {
				t.Errorf("span = %+v, want [0, %d]", span, m.LastNs-m.FirstNs+1)
			}
			var proto [4]int64
			var bytes int64
			c.Packets(span, func(p Packet) bool { proto[p.Proto]++; bytes += int64(p.Size); return true })
			if proto[ProtoTCP] != m.TCP || proto[ProtoUDP] != m.UDP || proto[ProtoICMP] != m.ICMP || bytes != m.Bytes {
				t.Errorf("tcp/udp/icmp/bytes = %d/%d/%d/%d, want %d/%d/%d/%d",
					proto[ProtoTCP], proto[ProtoUDP], proto[ProtoICMP], bytes, m.TCP, m.UDP, m.ICMP, m.Bytes)
			}
			var total Bucket
			for _, b := range c.Activity(span, 37) {
				total.Packets += b.Packets
				total.Bytes += b.Bytes
			}
			if total.Packets != m.IP || total.Bytes != m.Bytes {
				t.Errorf("activity total = %+v, want %d packets, %d bytes", total, m.IP, m.Bytes)
			}
			var convPackets int64
			for _, a := range c.ConversationActivity(span) {
				convPackets += a.Packets
			}
			if convPackets != m.IP {
				t.Errorf("conversation activity packets = %d, want %d", convPackets, m.IP)
			}
		})
	}
}

func TestPacketsWindowIsHalfOpen(t *testing.T) {
	c, _ := openTestdata(t, "small.pcap")
	var all []Packet
	c.Packets(c.Span(), func(p Packet) bool { all = append(all, p); return true })
	mid := all[len(all)/2].Offset
	var before, after int
	c.Packets(Window{c.Span().Start, mid}, func(Packet) bool { before++; return true })
	c.Packets(Window{mid, c.Span().End}, func(Packet) bool { after++; return true })
	if before+after != len(all) || after == 0 {
		t.Fatalf("split at %v: %d + %d, want %d", mid, before, after, len(all))
	}
}

func TestNotACapture(t *testing.T) {
	if _, err := open(bytes.NewReader([]byte("hello, not a capture")), nil, 20); err != ErrNotCapture {
		t.Fatalf("err = %v, want ErrNotCapture", err)
	}
}

func TestTruncatedFileKeepsWhatCameBefore(t *testing.T) {
	b, err := os.ReadFile("../../testdata/small.pcap")
	if err != nil {
		t.Fatal(err)
	}
	cut := b[:len(b)/2] // ends mid-record
	c, err := open(bytes.NewReader(cut), nil, int64(len(cut)))
	if err != nil {
		t.Fatal(err)
	}
	c.Wait()
	s := c.Stats()
	if s.IP == 0 || c.Progress().Err != nil {
		t.Fatalf("stats = %+v, err = %v: want packets indexed and no error", s, c.Progress().Err)
	}
}

func TestCloseStopsIndexing(t *testing.T) {
	c, err := open(io.MultiReader(bytes.NewReader(mustRead(t, "../../testdata/small.pcap")), endless{}), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	if !c.Progress().Done {
		t.Fatal("not done after Close")
	}
}

// pausedReader stops the read that passes at bytes until resume is closed.
type pausedReader struct {
	r               io.Reader
	at, read        int64
	reached, resume chan struct{}
}

func (p *pausedReader) Read(b []byte) (int, error) {
	if p.read >= p.at {
		if p.reached != nil {
			close(p.reached)
			<-p.resume
			p.reached = nil
		}
	}
	n, err := p.r.Read(b)
	p.read += int64(n)
	return n, err
}

// TestCancelStopsReading: a cancel is noticed at the next read, of at most 128 KiB, not after the
// batch of 4,096 frames: in a long run of blocks that are no packets, which never fills one, and
// with full-size frames, whose batch is 6 MB (#65).
func TestCancelStopsReading(t *testing.T) {
	stats := newNg(1)
	stats.epb(0, y2020, udpFrame)
	for range 1 << 18 {
		stats.block(5, make([]byte, 16)) // interface statistics
	}
	for name, data := range map[string][]byte{"no packets": stats.Bytes(), "full-size frames": nPcap(5000, 1450)} {
		const at = 1 << 20
		r := &pausedReader{r: bytes.NewReader(data), at: at, reached: make(chan struct{}), resume: make(chan struct{})}
		reached := r.reached
		c, err := open(r, nil, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		<-reached
		c.cancel()
		close(r.resume)
		c.Cancel()
		if n := r.read - at; n > 256<<10 {
			t.Errorf("%s: read %d KiB more of %d after the cancel", name, n>>10, (len(data)-at)>>10)
		}
		if p := c.Progress(); !p.Done || !p.Cancelled || p.Err != nil || c.Stats().IP == 0 || c.Stats().Damaged {
			t.Errorf("%s: progress %+v, stats %+v; want done, cancelled, no error, packets kept", name, p, c.Stats())
		}
		c.Close()
	}
}

// TestStallIndexing: a stalled indexer keeps Cancel waiting until it is released.
func TestStallIndexing(t *testing.T) {
	release := StallIndexingForTest()
	defer release()
	c, err := open(bytes.NewReader(nPcap(10, 0)), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { c.Cancel(); close(done) }()
	select {
	case <-done:
		t.Fatal("Cancel returned while indexing was stalled")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	within(t, 10*time.Second, "Cancel after the release", func() { <-done })
	c.Close()
}

// endless yields valid pcap records forever (a zero-length frame each).
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FuzzOpen feeds arbitrary bytes to the readers and the decoder: no panic, no hang (D25).
func FuzzOpen(f *testing.F) {
	for _, name := range []string{"small.pcap", "small.pcapng", "malformed.pcap"} {
		b := mustReadF(f, "../../testdata/"+name)
		f.Add(b[:min(len(b), 4096)])
	}
	f.Add(pcapAt(f, time.Unix(0, 0), time.Unix(1e9, 0))) // a span of 31 years
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := open(bytes.NewReader(data), nil, int64(len(data)))
		if err != nil {
			return
		}
		c.Wait()
		s := c.Stats()
		if s.IP+s.NonIP+s.Untracked+s.MalformedTotal() != s.Frames {
			t.Fatalf("frames %d != ip %d + nonIP %d + untracked %d + malformed %d", s.Frames, s.IP, s.NonIP, s.Untracked, s.MalformedTotal())
		}
		// The queries the UI makes must hold up too: every indexed packet lands in a bucket.
		var n int64
		for _, b := range c.Activity(c.Span(), 400) {
			n += b.Packets
		}
		if n != s.IP {
			t.Fatalf("activity counts %d packets, want %d", n, s.IP)
		}
		c.ConversationActivity(c.Span())
		c.FlowActivity(Window{c.Span().Start, c.Span().End - 1})
		c.Pulses(c.Span().End/64+1, -2, 68)
		c.Pulses(1, math.MaxInt-2, 5)
		c.Pulses(time.Duration(math.MaxInt64), math.MinInt, math.MaxInt)
	})
}

func mustReadF(f *testing.F, path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	return b
}
