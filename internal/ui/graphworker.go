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
	nodes []int32
	edges [][2]int32
}

// layoutSnap is one published picture: world positions by endpoint ID, ok false where an
// endpoint isn't drawn. It is never changed after it is published.
type layoutSnap struct {
	pos     []f32.Point
	ok      []bool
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
			l.setGraph(g.nodes, g.edges)
			changed = true
		}
		if !l.settled() {
			l.step()
			changed = true
		}
		if changed && (l.settled() || time.Since(last) >= publishEvery) {
			w.publish(&l)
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

func (w *layoutWorker) publish(l *forceLayout) {
	s := &layoutSnap{settled: l.settled()}
	s.pos, s.ok = l.positions(nil, nil)
	w.snap.Store(s)
	if w.wake != nil {
		w.wake()
	}
}
