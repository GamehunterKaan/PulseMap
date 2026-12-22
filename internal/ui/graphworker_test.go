package ui

import (
	"sync/atomic"
	"testing"
	"time"
)

// The worker settles a graph on its own goroutine and publishes snapshots that readers on
// another goroutine can use while new graphs and shapes keep arriving (run with -race).
func TestLayoutWorker(t *testing.T) {
	var wakes atomic.Int32
	w := startLayoutWorker(func() { wakes.Add(1) })
	defer w.stop()

	nodes, edges := testGraph(40, 20, 6, 5)
	stopRead := make(chan struct{})
	readDone := make(chan struct{})
	go func() { // a reader that never stops looking, as frames do
		defer close(readDone)
		for {
			select {
			case <-stopRead:
				return
			default:
			}
			if s := w.snap.Load(); s != nil {
				for i := range s.nodes {
					_ = s.pos[i].X + s.pos[i].Y + float32(s.nodes[i])
				}
			}
		}
	}()
	for i := 10; i <= len(nodes); i += 10 { // the graph grows while indexing
		w.setGraph(layoutGraph{nodes: nodes[:i], edges: edgesWithin(edges, nodes[:i])})
		w.setAspect(1 + float32(i%3)*0.4)
		time.Sleep(time.Millisecond)
	}
	w.setGraph(layoutGraph{nodes: nodes, edges: edges})
	w.setAspect(1.6)

	deadline := time.Now().Add(10 * time.Second)
	for {
		if s := w.snap.Load(); s != nil && s.settled && len(s.nodes) == len(nodes) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker did not settle the final graph")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(stopRead)
	<-readDone
	s := w.snap.Load()
	if len(s.pos) != len(nodes) {
		t.Fatalf("%d positions for %d endpoints", len(s.pos), len(nodes))
	}
	if wakes.Load() == 0 {
		t.Fatal("the worker never woke the window")
	}
	// Settled, it idles: no further snapshots until something changes.
	// The snapshot above may be of the loop's last graph, the one after it still to come.
	for {
		time.Sleep(50 * time.Millisecond)
		now := w.snap.Load()
		if now == s {
			break
		}
		if s = now; time.Now().After(deadline) {
			t.Fatal("a settled worker kept publishing")
		}
	}
}

func edgesWithin(edges [][2]int32, nodes []int32) [][2]int32 {
	in := map[int32]bool{}
	for _, n := range nodes {
		in[n] = true
	}
	var out [][2]int32
	for _, e := range edges {
		if in[e[0]] && in[e[1]] {
			out = append(out, e)
		}
	}
	return out
}
