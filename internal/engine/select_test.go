package engine

import (
	"slices"
	"testing"
	"time"
)

// Tests of selection views and Release (E2 items 3 and 4, D89).

func frames(v *View) []uint64 {
	var out []uint64
	v.Packets(v.Span(), func(p Packet) bool { out = append(out, p.Frame); return true })
	slices.Sort(out)
	return out
}

// A selection view counts the packets of the endpoints, conversations or flows selected, and of
// those only what its filtered view matches (flowCapture's frames, contract_test.go).
func TestSelectionViews(t *testing.T) {
	c := openBytes(t, flowCapture(t))
	ep3 := EndpointID(2) // .3: endpoints are numbered as first seen, .1, .2, .3
	if c.Endpoints()[ep3].Addr.As4()[3] != 3 {
		t.Fatalf("endpoint %d is %v", ep3, c.Endpoints()[ep3].Addr)
	}
	for _, tc := range []struct {
		name string
		s    Selection
		want []uint64
	}{
		{"endpoint .3", Selection{Endpoints: []EndpointID{ep3}}, []uint64{3}},
		{"conversation 0", Selection{Conversations: []ConversationID{0}}, []uint64{1, 2, 5, 6, 7}},
		{"flow 2", Selection{Flows: []FlowID{2}}, []uint64{5}},
		{"union", Selection{Endpoints: []EndpointID{ep3}, Flows: []FlowID{2}}, []uint64{3, 5}},
		{"nothing", Selection{Flows: []FlowID{99, 1 << 31}}, nil},
	} {
		if got := frames(c.Select(tc.s)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: frames %v, want %v", tc.name, got, tc.want)
		}
	}
	f, err := ParseFilter("tcp dst port 80")
	if err != nil {
		t.Fatal(err)
	}
	fv := c.Filter(f)
	waitDone(t, fv)
	sv := fv.Select(Selection{Conversations: []ConversationID{0}})
	if got := frames(sv); !slices.Equal(got, []uint64{1, 7}) {
		t.Errorf("selected and filtered: frames %v, want [1 7]", got)
	}
	if got := frames(sv.Select(Selection{Flows: []FlowID{1}})); got != nil {
		t.Errorf("a selection of a selection view selects from its filtered view: frames %v", got)
	}
	if sv.Progress() != fv.Progress() {
		t.Error("a selection view's progress is its view's")
	}
}

// A selection view's queries scan, using none of its filtered view's block totals, and agree
// with a walk of its packets.
func TestSelectionViewActivityIsExact(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	f, err := ParseFilter("udp or tcp")
	if err != nil {
		t.Fatal(err)
	}
	fv := c.Filter(f)
	waitDone(t, fv)
	sv := fv.Select(Selection{Endpoints: []EndpointID{0, 3}})
	span := sv.Span()
	want := make([]Bucket, 23)
	var n int64
	sv.Packets(span, func(p Packet) bool {
		want[slice(span, 23, int64(p.Offset))].Packets++
		want[slice(span, 23, int64(p.Offset))].Bytes += int64(p.Size)
		n++
		return true
	})
	if got := sv.Activity(span, 23); !slices.Equal(got, want) || n == 0 || n == c.Stats().IP {
		t.Fatalf("activity %v, want %v (%d of %d packets)", got, want, n, c.Stats().IP)
	}
	var fa int64
	for _, a := range sv.FlowActivity(span) {
		fa += a.Packets
	}
	if fa != n {
		t.Fatalf("flow activity %d packets, want %d", fa, n)
	}
}

// Release empties a filtered or selection view's window queries and stops a filtered view's
// pass; the selection views of a released view are released with it; the capture's own view
// can't be released.
func TestRelease(t *testing.T) {
	c := openBytes(t, flowCapture(t))
	c.Release()
	if len(frames(c.View)) == 0 {
		t.Fatal("Release emptied the capture's own view")
	}
	f, err := ParseFilter("tcp or udp")
	if err != nil {
		t.Fatal(err)
	}
	v, p := steppedView(c, f)
	sv := v.Select(Selection{Conversations: []ConversationID{0, 1}})
	evaluateAll(c, p)
	other := v.Select(Selection{Conversations: []ConversationID{0}})
	if len(frames(sv)) == 0 || len(frames(other)) == 0 {
		t.Fatal("selection views empty before Release")
	}
	sv.Release()
	if frames(sv) != nil || len(frames(other)) == 0 || len(frames(v)) == 0 {
		t.Fatal("releasing a selection view must empty it alone")
	}
	v.Release()
	p.run(c.x) // returns at once: stopped
	if p.filtered(0) != nil || v.Progress().Done {
		t.Fatal("a released view's pass went on")
	}
	span := c.Span()
	if frames(v) != nil || frames(other) != nil || v.FlowActivity(span) != nil || v.Activity(span, 4)[0].Packets != 0 ||
		v.ProtocolActivity(span) != ([ProtoICMP + 1]Bucket{}) || len(v.Pulses(time.Millisecond, 0, 10).Pulses) != 0 {
		t.Fatal("a released view or its selection view still answers")
	}
}
