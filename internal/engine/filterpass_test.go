package engine

import (
	"io"
	"sync"
	"testing"
	"time"
)

// Tests of a filtered view's pass running off the caller (#10, D67).

// steppedView is a filtered view whose pass runs only when the test steps it.
func steppedView(c *Capture, f *Filter) (*View, *filterPass) {
	p := newFilterPass(f)
	return &View{x: c.x, pass: p}, p
}

// evaluateAll steps p until its flow set covers every flow of c's finished index; it passes no
// chunk, since a step evaluates flows before it passes anything.
func evaluateAll(c *Capture, p *filterPass) {
	for len(p.flows())/2 < len(c.Flows()) {
		p.step(c.x)
	}
}

// waitDone waits for v's pass to catch up with a finished index.
func waitDone(t *testing.T, v *View) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !v.Progress().Done; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("pass not done: %+v", v.Progress())
		}
	}
}

// within fails the test if fn doesn't return within d.
func within(t *testing.T, d time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s blocked for %v", what, d)
	}
}

// gateNode evaluates its node only once gate is closed, and closes entered when first asked.
type gateNode struct {
	node
	gate    chan struct{}
	entered func()
}

func (n gateNode) eval(k *packetKey) bool {
	n.entered()
	<-n.gate
	return n.node.eval(k)
}

// queryAll calls every query of v once.
func queryAll(v *View) {
	span := v.Span()
	v.Activity(span, 50)
	v.ProtocolActivity(span)
	v.ConversationActivity(Window{span.Start, span.End / 2})
	v.FlowActivity(span)
	v.Pulses(max(1, span.End/16), 0, 16)
	v.Packets(span, func(Packet) bool { return true })
	v.Progress()
}

// While the filter's evaluation is stuck, queries on the view answer at once and indexing goes
// on publishing: neither waits for the flow set (#10). Once it is let through, the view answers
// as one whose filter never waited.
func TestFilterNeverBlocksQueriesOrIndexing(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	pr, pw := io.Pipe()
	more := make(chan struct{})
	go func() {
		pw.Write(b[:len(b)/2])
		<-more
		pw.Write(b[len(b)/2:])
		pw.Close()
	}()
	c, err := open(pr, nil, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	t.Cleanup(func() { pw.CloseWithError(io.ErrClosedPipe) }) // runs first: unblocks indexing

	plain, err := ParseFilter("src host 192.0.2.3 or udp")
	if err != nil {
		t.Fatal(err)
	}
	gate, entered := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	v := c.Filter(&Filter{expr: plain.expr, root: gateNode{plain.root, gate, sync.OnceFunc(func() { close(entered) })}})
	select {
	case <-entered: // the pass is inside the filter, stuck
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never evaluated the filter")
	}
	within(t, 5*time.Second, "queries", func() { queryAll(v) })
	if a := v.FlowActivity(v.Span()); len(a) != 0 || v.Progress().Done {
		t.Fatalf("nothing evaluated, yet %d flows answered (done %v)", len(a), v.Progress().Done)
	}
	close(more)
	within(t, 10*time.Second, "indexing", c.Wait)
	release()
	waitDone(t, v)

	ref := c.Filter(plain)
	waitDone(t, ref)
	got, want := v.FlowActivity(c.Span()), ref.FlowActivity(c.Span())
	if len(got) == 0 || len(got) != len(want) {
		t.Fatalf("%d flows, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("flow %+v, want %+v", got[i], want[i])
		}
	}
}

// A filtered view in its three states: part of the flow set evaluated, the set complete but no
// chunk passed, and the pass done. Partial answers undercount and never overcount; the other two
// are exact, by scanning and by block totals.
func TestFilterPassStates(t *testing.T) {
	b, _, _ := shuffledCapture(t, 3*chunkLen+777, 40*time.Millisecond)
	c := openBytes(t, b)
	f, err := ParseFilter("src host 192.0.2.3 or udp")
	if err != nil {
		t.Fatal(err)
	}
	ref := c.Filter(f)
	waitDone(t, ref)
	span := c.Span()
	refFlows := map[FlowID]FlowActivity{}
	for _, a := range ref.FlowActivity(span) {
		refFlows[a.Flow] = a
	}
	refBuckets := ref.Activity(span, 61)
	if len(refFlows) < 3 {
		t.Fatalf("the filter matches %d flows: too few to see a partial set", len(refFlows))
	}

	defer func(n int) { flowStep = n }(flowStep)
	flowStep = 1
	v, p := steppedView(c, f)
	exact := func(when string) {
		t.Helper()
		got := v.FlowActivity(span)
		if len(got) != len(refFlows) {
			t.Fatalf("%s: %d flows, want %d", when, len(got), len(refFlows))
		}
		for i, b := range v.Activity(span, 61) {
			if b != refBuckets[i] {
				t.Fatalf("%s: bucket %d = %+v, want %+v", when, i, b, refBuckets[i])
			}
		}
		if g, w := v.ProtocolActivity(span), ref.ProtocolActivity(span); g != w {
			t.Fatalf("%s: protocols %+v, want %+v", when, g, w)
		}
	}

	if a := v.FlowActivity(span); len(a) != 0 || v.Progress().Done {
		t.Fatalf("before any step: %d flows, done %v", len(a), v.Progress().Done)
	}
	var partial []FlowActivity
	for len(partial) == 0 { // one flow per step, so this stops at the first matching flow
		p.step(c.x)
		partial = v.FlowActivity(span)
	}
	if len(partial) != 1 || v.Progress().Done {
		t.Fatalf("one matching flow evaluated: %d of %d flows answered, done %v", len(partial), len(refFlows), v.Progress().Done)
	}
	for _, a := range partial {
		if refFlows[a.Flow] != a {
			t.Fatalf("partial set: %+v, want %+v", a, refFlows[a.Flow])
		}
	}
	for i, b := range v.Activity(span, 61) {
		if b.Packets > refBuckets[i].Packets || b.Bytes > refBuckets[i].Bytes {
			t.Fatalf("partial set: bucket %d = %+v, over %+v", i, b, refBuckets[i])
		}
	}

	evaluateAll(c, p)
	if p.filtered(0) != nil || v.Progress().Done {
		t.Fatal("the set is complete, yet a chunk is passed or the pass done")
	}
	exact("set complete, no chunk passed")

	p.run(c.x)
	if pr := v.Progress(); !pr.Done || pr.BytesRead != pr.TotalBytes || p.filtered(0) == nil {
		t.Fatalf("pass done at %+v", pr)
	}
	exact("after the pass")
}
