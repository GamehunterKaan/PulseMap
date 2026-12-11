package ui

import (
	"sync"
	"sync/atomic"
	"time"

	"gioui.org/f32"
)

// layoutWorker runs a forceLayout on its own goroutine (D71), so a large graph never slows a
// frame. The UI hands it a graph or a pane shape and reads the latest immutable snapshot; the
// worker owns the layout and wakes the window whenever it publishes.
type layoutWorker struct {
	mu     sync.Mutex
	graph  *layoutGraph // waiting to be applied, or nil
	aspect float32      // waiting to be applied, or 0

	snap atomic.Pointer[layoutSnap]
	wake func()
	kick chan struct{}
	quit chan struct{}
	done chan struct{}
}

type layoutGraph struct {
	nodes  []int32
	edges  [][2]int32
	weight []float32 // by index in nodes: a node's room, as a multiple of sep (nil: all 1)
	group  []int32   // by index in nodes: its subnet, numbered from 0 (nil: none)
	sep    float32   // the least distance between two nodes of weight 1 (forceLayout.sep)
	pull   float32   // how strongly a subnet's nodes are pulled together (forceLayout.pull)
	soften float32   // how much weaker a hub's edges pull (forceLayout.soften)
}

// layoutSnap is one published picture: the world position of each of nodes, which are the
// endpoint IDs of the graph it lays out. Its size follows what is drawn, not the capture. It is
// never changed after it is published.
type layoutSnap struct {
	nodes   []int32
	pos     []f32.Point
	settled bool
}

// publishEvery bounds how often a moving layout is published: about a frame.
const publishEvery = 15 * time.Millisecond

func startLayoutWorker(wake func()) *layoutWorker {
	w := &layoutWorker{wake: wake, kick: make(chan struct{}, 1), quit: make(chan struct{}), done: make(chan struct{})}
	go w.run()
	return w
}

// setGraph hands the worker a new graph; it replaces one not yet applied.
func (w *layoutWorker) setGraph(g layoutGraph) {
	w.mu.Lock()
	w.graph = &g
	w.mu.Unlock()
	w.poke()
}

// setAspect hands the worker the pane's shape, which the packing follows.
func (w *layoutWorker) setAspect(a float32) {
	w.mu.Lock()
	w.aspect = a
	w.mu.Unlock()
	w.poke()
}

func (w *layoutWorker) poke() {
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// stop ends the goroutine and waits for it.
func (w *layoutWorker) stop() {
	close(w.quit)
	<-w.done
}

func (w *layoutWorker) run() {
	defer close(w.done)
	var l forceLayout
	var nodes []int32
	var last time.Time
	for {
		w.mu.Lock()
		g, a := w.graph, w.aspect
		w.graph, w.aspect = nil, 0
		w.mu.Unlock()
		changed := false
		if a > 0 {
			l.aspect = a
			l.pack()
			changed = true
		}
		if g != nil {
			l.apply(*g)
			nodes = g.nodes
			changed = true
		}
		if !l.settled() {
			l.step()
			changed = true
		}
		if changed && (l.settled() || time.Since(last) >= publishEvery) {
			w.publish(&l, nodes)
			last = time.Now()
		}
		if l.settled() {
			select { // idle until there is something new
			case <-w.quit:
				return
			case <-w.kick:
			}
			continue
		}
		select {
		case <-w.quit:
			return
		default:
		}
	}
}

func (w *layoutWorker) publish(l *forceLayout, nodes []int32) {
	s := &layoutSnap{nodes: nodes, pos: make([]f32.Point, len(nodes)), settled: l.settled()}
	for i, n := range nodes {
		s.pos[i] = l.at(n)
	}
	w.snap.Store(s)
	if w.wake != nil {
		w.wake()
	}
}
