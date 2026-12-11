package main

import (
	"bytes"
	"fmt"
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
}

func roundTrip(t *testing.T, o options, ext string) {
	{
		t.Run(fmt.Sprintf("%s flows=%d", ext, o.Flows), func(t *testing.T) {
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
	o := options{Packets: 300, Hosts: 10, Seed: 3, Rate: 100, IPv6: 0.5, NonIP: 0.1, Malformed: 0.1}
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
		t.Fatal("same options gave different bytes")
	}
}
