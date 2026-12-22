package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests of Capture.Export (D122): what the index numbers is what the copier writes.

// openFile writes b to a new file named name in dir and opens it, indexed to the end.
func openFile(t *testing.T, dir, name string, b []byte) *Capture {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.Wait()
	return c
}

// seen is a packet as another capture of the same packets sees it: its time, not its offset.
type seen struct {
	at    int64
	size  uint32
	proto Proto
}

func seenIn(c *Capture, v *View, w Window) (out []seen) {
	v.Packets(w, func(p Packet) bool {
		out = append(out, seen{c.Start().Add(p.Offset).UnixNano(), p.Size, p.Proto})
		return true
	})
	return out
}

// The packets of a view in a window, exported, reopen as the same packets: from a pcap with
// non-IP frames and fragments, a pcapng, and a pcapng with a damaged block skipped (D32).
func TestExportRoundTrip(t *testing.T) {
	dir := t.TempDir()
	damaged := newNg(1)
	damaged.epb(0, y2020, udpFrame)
	damaged.epb(0, y2020+1, udpFrame)
	raw := damaged.Bytes()
	raw[len(raw)-1] ^= 0xff // the second block's trailing length: skipped
	damaged = &ng{}
	damaged.Write(raw)
	damaged.epb(0, y2020+2, udpFrame)
	damaged.epb(0, y2020+3, udpFrame)

	filter := func(expr string) *Filter {
		f, err := ParseFilter(expr)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	captures := []struct {
		name string
		b    []byte
	}{
		{"flows.pcap", flowCapture(t)},
		{"flows.pcapng", mustRead(t, "../../testdata/flows.pcapng")},
		{"damaged.pcapng", damaged.Bytes()},
	}
	for _, cp := range captures {
		c := openFile(t, dir, cp.name, cp.b)
		span := c.Span()
		fv := c.Filter(filter("tcp or icmp"))
		views := []struct {
			name string
			v    *View
			w    Window
		}{
			{"whole", c.View, span},
			{"window", c.View, Window{span.Start + time.Microsecond, span.End - time.Microsecond}},
			{"filtered", fv, span},
			{"selected", c.Select(Selection{Conversations: []ConversationID{0}}), span},
			{"filtered and selected", fv.Select(Selection{Conversations: []ConversationID{0}}), span},
		}
		for i, tc := range views {
			dst := filepath.Join(dir, strings.Join([]string{cp.name, "out", string(rune('a' + i)), filepath.Ext(cp.name)}, ""))
			res, err := c.Export(context.Background(), dst, tc.v, tc.w, ExportOptions{})
			want := seenIn(c, tc.v, tc.w)
			if len(want) == 0 {
				if err == nil {
					t.Errorf("%s, %s: nothing to export, no error", cp.name, tc.name)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s, %s: %v", cp.name, tc.name, err)
			}
			if res.Packets != int64(len(want)) || res.Secrets {
				t.Errorf("%s, %s: result %+v, want %d packets", cp.name, tc.name, res, len(want))
			}
			out, err := Open(dst)
			if err != nil {
				t.Fatal(err)
			}
			out.Wait()
			got := seenIn(out, out.View, out.Span())
			if s := out.Stats(); s.Damaged || s.MalformedTotal() != 0 {
				t.Errorf("%s, %s: export reads damaged: %+v", cp.name, tc.name, s)
			}
			out.Close()
			if !slices.Equal(got, want) {
				t.Errorf("%s, %s: exported packets\n%v\nwant\n%v", cp.name, tc.name, got, want)
			}
		}
	}
}

// Export refuses what it must and leaves no file behind.
func TestExportRefuses(t *testing.T) {
	dir := t.TempDir()
	b := flowCapture(t)
	c := openFile(t, dir, "src.pcap", b)
	other := openFile(t, dir, "other.pcap", b)
	ctx := context.Background()
	dst := filepath.Join(dir, "out.pcap")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	link := filepath.Join(dir, "link.pcap")
	if err := os.Link(filepath.Join(dir, "src.pcap"), link); err != nil {
		t.Fatal(err)
	}
	released := c.Select(Selection{Flows: []FlowID{0}})
	released.Release()
	for _, tc := range []struct {
		name string
		c    *Capture
		ctx  context.Context
		dst  string
		v    *View
	}{
		{"the capture itself", c, ctx, filepath.Join(dir, "src.pcap"), c.View},
		{"the capture itself, by another name", c, ctx, link, c.View},
		{"nothing selected", c, ctx, dst, c.Select(Selection{Flows: []FlowID{99}})},
		{"another capture's view", c, ctx, dst, other.View},
		{"a released view", c, ctx, dst, released},
		{"cancelled", c, cancelled, dst, c.View},
		{"not opened from a file", openBytes(t, b), ctx, dst, nil},
	} {
		v := tc.v
		if v == nil {
			v = tc.c.View
		}
		if _, err := tc.c.Export(tc.ctx, tc.dst, v, Window{0, time.Hour}, ExportOptions{}); err == nil {
			t.Errorf("%s: exported", tc.name)
		}
	}
	// A capture file changed since it was opened.
	if err := os.WriteFile(filepath.Join(dir, "other.pcap"), append(b, 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Export(ctx, dst, other.View, Window{0, time.Hour}, ExportOptions{}); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("a changed capture: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "src.pcap")); !slices.Equal(got, b) {
		t.Error("the capture was overwritten")
	}
	names, _ := os.ReadDir(dir)
	if len(names) != 3 {
		t.Errorf("files left: %v", names)
	}
}

// Progress reports bytes read up to the capture's size, and a cancel mid-copy leaves no file.
// TestExportClosedWhileMarking: a capture closed while an export marks its packets ends it with an
// error, never a file with some of them (#94).
func TestExportClosedWhileMarking(t *testing.T) {
	dir := t.TempDir()
	c := openFile(t, dir, "a.pcap", nPcap(3*chunkLen, 0))
	c.x.mu.Lock()
	var once sync.Once
	c.x.file = readHook{c.x.file, func() {
		once.Do(func() { // in the first chunk, whose scan ends before Close gets the index's lock
			go c.Close()
			for !c.x.closed.Load() {
				time.Sleep(time.Millisecond)
			}
		})
	}}
	c.x.mu.Unlock()
	dst := filepath.Join(dir, "out.pcap")
	res, err := c.Export(context.Background(), dst, c.View, c.Span(), ExportOptions{})
	if err == nil {
		t.Errorf("exported %d of %d packets without an error", res.Packets, 3*chunkLen)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Error("a file was left")
	}
}

func TestExportProgressAndCancel(t *testing.T) {
	dir := t.TempDir()
	b := flowCapture(t)
	c := openFile(t, dir, "src.pcap", b)
	var last, total int64
	if _, err := c.Export(context.Background(), filepath.Join(dir, "out.pcap"), c.View, c.Span(), ExportOptions{Progress: func(r, n int64) { last, total = r, n }}); err != nil {
		t.Fatal(err)
	}
	if total != int64(len(b)) || last <= 0 || last > total {
		t.Errorf("progress %d of %d, file %d bytes", last, total, len(b))
	}
	ctx, cancel := context.WithCancel(context.Background())
	_, err := c.Export(ctx, filepath.Join(dir, "cancelled.pcap"), c.View, c.Span(), ExportOptions{Progress: func(int64, int64) { cancel() }})
	if err == nil {
		t.Fatal("cancelled mid-copy: exported")
	}
	if names, _ := os.ReadDir(dir); len(names) != 2 {
		t.Errorf("files left: %v", names)
	}
}
