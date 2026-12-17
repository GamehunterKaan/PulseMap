package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseFinding(t *testing.T) {
	for _, tc := range []struct {
		expr     string
		pos, end int // UsesFindings; end 0: none
	}{
		{"finding", 0, 7},
		{"finding scan", 0, 7},
		{"finding scan.port", 0, 7},
		{"finding watch", 0, 7},
		{"tcp and finding mac.sweep", 8, 15},
		{"not finding", 4, 11},
		{"(finding) or (finding scan)", 1, 8},
		{"finding and host 192.0.2.1", 0, 7},
		{"!finding&&udp", 1, 8},
		{"tcp port 80", 0, 0},
	} {
		f, err := ParseFilter(tc.expr)
		if err != nil {
			t.Errorf("%q: %v", tc.expr, err)
			continue
		}
		pos, end, ok := f.UsesFindings()
		if ok != (tc.end != 0) || pos != tc.pos || end != tc.end {
			t.Errorf("%q: UsesFindings %d %d %v", tc.expr, pos, end, ok)
		}
	}
	for _, tc := range []struct {
		expr, at, msg string
	}{
		{"finding bogus", "bogus", "no finding kind"},
		{"finding scan.bogus", "scan.bogus", "no finding kind"},
		{"finding 192.0.2.1", "192.0.2.1", "no finding kind"},
		{"finding context", "context", "no flows"},
		{"finding context.gap", "context.gap", "no flows"},
		{"finding host 192.0.2.1", "host", "expected \"and\""},
		{"finding scan scan", "scan", "unexpected"},
		{strings.Repeat("finding or ", 32) + "finding", "finding", "more than 32"},
	} {
		_, err := ParseFilter(tc.expr)
		fe, ok := err.(*FilterError)
		if !ok {
			t.Errorf("%q: %v", tc.expr, err)
			continue
		}
		at := tc.expr[fe.Pos:fe.End]
		if !strings.HasPrefix(tc.at, at) || !strings.Contains(fe.Msg, tc.msg) {
			t.Errorf("%q: %q at %q", tc.expr, fe.Msg, at)
		}
	}
}

// packets counts v's packets over the span.
func packets(c *Capture, v *View) (n int) {
	v.Packets(c.Span(), func(Packet) bool { n++; return true })
	return n
}

// TestFindingFilter: finding views wait while no list is set, follow each new list from nothing,
// keep a list served through a rerun, and say Done only for the list now set (D196 §4.3, §11).
// findingsCapture: flow 0 tcp (frames 1, 2, 7), 1 udp (3), 2 icmp (5), 3 a fragment (6).
func TestFindingFilter(t *testing.T) {
	defer func(n int) { flowStep = n }(flowStep)
	flowStep = 1 // passes evaluate one flow a step: partial sets are seen
	c := findingsCapture(t)
	view := func(expr string) *View {
		f, err := ParseFilter(expr)
		if err != nil {
			t.Fatal(err)
		}
		return c.Filter(f)
	}
	scan, not, conn, tcp := view("finding scan"), view("not finding"), view("finding conn.failed"), view("tcp")
	sel := scan.Select(Selection{Flows: []FlowID{0, 1}})
	all := []*View{scan, not, conn}
	want := func(when string, counts ...int) {
		t.Helper()
		for i, v := range all {
			waitDone(t, v)
			if n := packets(c, v); n != counts[i] {
				t.Errorf("%s: view %d has %d packets, want %d", when, i, n, counts[i])
			}
		}
	}
	want("phase None, no list", 0, 6, 0)

	c.ExpectFindings()
	for i, v := range append(all, sel) {
		if v.Progress().Done {
			t.Errorf("expected: view %d still Done", i)
		}
	}
	c.FindingsProgress(1, 2)
	time.Sleep(100 * time.Millisecond)
	for i, v := range all {
		if v.Progress().Done || packets(c, v) != 0 {
			t.Errorf("waiting: view %d Done %v with %d packets", i, v.Progress().Done, packets(c, v))
		}
	}
	waitDone(t, tcp) // a view without finding never waits on detection

	s := set(t, kind(t, "scan.port"), 0)
	s.Findings = append(s.Findings, Finding{Kind: kind(t, "conn.failed"), Grade: GradeLow, Subject: Selection{Flows: []FlowID{1}},
		Flows: []FlowID{1}, Spans: []Window{{0, time.Millisecond}}})
	s.KindFlows[kind(t, "conn.failed")] = flowBits(4, 1)
	if err := c.SetFindings(s); err != nil {
		t.Fatal(err)
	}
	want("list set", 3, 2, 1)
	waitDone(t, sel)
	if n := packets(c, sel); n != 3 {
		t.Errorf("selection of the finding view: %d packets", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, marks, _ := scan.Findings(); len(marks) != 2 || !marks[0] || marks[1]; _, marks, _ = scan.Findings() {
		if time.Now().After(deadline) {
			t.Fatalf("marks %v", marks)
		}
		time.Sleep(time.Millisecond)
	}

	// A rerun keeps the list served: the views stay Done.
	c.ExpectFindings()
	c.FindingsProgress(0, 2)
	for i, v := range all {
		if !v.Progress().Done {
			t.Errorf("rerun: view %d not Done", i)
		}
	}
	want("rerun", 3, 2, 1)

	// A new list resets them at once.
	ch := c.Changes()
	if err := c.SetFindings(set(t, kind(t, "scan.sweep"), 2, 3)); err != nil {
		t.Fatal(err)
	}
	for i, v := range all {
		if v.Progress().Done {
			t.Errorf("new list: view %d still Done", i)
		}
	}
	want("new list", 2, 4, 0)
	waitDone(t, sel)
	if n := packets(c, sel); n != 0 { // flows 0 and 1, now outside the finding view
		t.Errorf("selection after the new list: %d packets", n)
	}
	if c.Changes() == ch {
		t.Error("Changes didn't move")
	}
	for _, marks, _ := scan.Findings(); len(marks) != 1 || !marks[0]; _, marks, _ = scan.Findings() {
		if time.Now().After(deadline) {
			t.Fatalf("marks after the new list %v", marks)
		}
		time.Sleep(time.Millisecond)
	}

	// Switching detection off is an empty list (D196 (a)).
	if err := c.SetFindings(FindingSet{}); err != nil {
		t.Fatal(err)
	}
	want("empty list", 0, 6, 0)

	// Released, a finding view's pass ends.
	scan.Release()
	time.Sleep(50 * time.Millisecond)
	if err := c.SetFindings(set(t, kind(t, "scan.port"), 0)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if scan.Progress().Done || packets(c, scan) != 0 {
		t.Error("a released view's pass went on")
	}
}

// TestFindingFilterLeavesNone: a cached reopen's finding views, Done in phase None, wait again
// once detection is attached (D196 §4.3 "Leaving a final phase").
func TestFindingFilterLeavesNone(t *testing.T) {
	c := findingsCapture(t)
	f, _ := ParseFilter("not finding scan")
	v := c.Filter(f)
	waitDone(t, v)
	if n := packets(c, v); n != 6 {
		t.Fatalf("phase None: %d packets", n)
	}
	c.ExpectFindings()
	if v.Progress().Done {
		t.Error("Done after ExpectFindings")
	}
	for deadline := time.Now().Add(5 * time.Second); packets(c, v) != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("waiting view still matches")
		}
	}
	c.EndFindings(nil) // stopped: final, no list
	waitDone(t, v)
	if n := packets(c, v); n != 6 {
		t.Errorf("stopped without a list: %d packets", n)
	}
}

// TestExportFindingView: an export of a finding view waits for its list and writes its packets.
func TestExportFindingView(t *testing.T) {
	dir := t.TempDir()
	c := openFile(t, dir, "in.pcap", flowCapture(t))
	f, _ := ParseFilter("finding scan.port")
	v := c.Filter(f)
	c.ExpectFindings()
	type result struct {
		res ExportResult
		err error
	}
	got := make(chan result, 1)
	dst := filepath.Join(dir, "out.pcap")
	go func() {
		r, err := c.Export(context.Background(), dst, v, c.Span(), ExportOptions{})
		got <- result{r, err}
	}()
	select {
	case r := <-got:
		t.Fatalf("exported before the list: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}
	if err := c.SetFindings(set(t, kind(t, "scan.port"), 0)); err != nil {
		t.Fatal(err)
	}
	r := <-got
	if r.err != nil || r.res.Packets != 3 {
		t.Fatalf("export: %+v", r)
	}
	if b, _ := os.ReadFile(dst); len(b) == 0 {
		t.Error("nothing written")
	}
}
