package detect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// Run is detection attached to one capture: Start makes it, Stop ends it, Rerun runs it again
// with other settings.
type Run struct {
	c        *engine.Capture
	onChange func()

	mu     sync.Mutex
	cur    *pass  // the pass running or last run
	served Config // the normalized config of the list this Run last handed to the capture
	have   bool   // whether it has handed one
}

// pass is one run of the detectors. state moves once from running to stopped (by Stop or a
// failure) or to setting (the pass hands its list to the engine), whichever comes first, so a
// stopped pass never sets a list and a finished one is never marked stopped.
type pass struct {
	cfg    Config // normalized
	cancel context.CancelFunc
	done   chan struct{}
	state  atomic.Int32
}

const (
	running int32 = iota
	setting
	stopped
)

// Start attaches detection to c: it says at once that findings are coming (so a `finding`
// filter waits for them), waits off the caller for indexing to end, runs every detector with
// cfg and hands the findings to c. onChange, if set, is called off the caller whenever the
// findings' state changes; it must not block. Every way out reaches a final phase: done,
// failed (a panic included) or stopped.
func Start(c *engine.Capture, cfg Config, onChange func()) *Run {
	r := &Run{c: c, onChange: onChange}
	c.ExpectFindings()
	r.notify()
	r.start(cfg, false)
	return r
}

// Rerun runs detection again with cfg, stopping a pass still running. The list served stays
// until the new one replaces it. The caller waits for settings to settle first (S3: 1 s).
func (r *Run) Rerun(cfg Config) { r.start(cfg, true) }

// Stop stops a pass still running and marks the findings stopped; the list served stays. It
// never blocks. A finished pass is left as it is.
func (r *Run) Stop() {
	r.mu.Lock()
	p := r.cur
	stop := p != nil && p.state.CompareAndSwap(running, stopped)
	if stop {
		p.cancel()
		r.c.EndFindings(nil) // under mu, so progress can't say running after it
	}
	r.mu.Unlock()
	if stop {
		r.notify()
	}
}

// Served returns the normalized config of the list this Run last handed to the capture (a
// kept set included), and false before it has handed one. A watch finding's Rule indexes its
// Watch. It stays through a Rerun that is running, stopped or failed, as the list does. Shared,
// read-only.
func (r *Run) Served() (Config, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.served, r.have
}

func (r *Run) notify() {
	if r.onChange != nil {
		r.onChange()
	}
}

func (r *Run) start(cfg Config, rerun bool) {
	ctx, cancel := context.WithCancel(context.Background())
	p := &pass{cancel: cancel, done: make(chan struct{})}
	r.mu.Lock()
	prev := r.cur
	r.cur = p
	r.mu.Unlock()
	if prev != nil && prev.state.CompareAndSwap(running, stopped) {
		prev.cancel() // superseded: the new pass reaches the final phase, not this one
	}
	go r.pass(ctx, p, prev, cfg, rerun)
}

func (r *Run) pass(ctx context.Context, p, prev *pass, cfg Config, rerun bool) {
	defer close(p.done)
	defer p.cancel()
	defer func() {
		if v := recover(); v != nil {
			r.fail(p, fmt.Errorf("detect: %v", v))
		}
	}()
	if prev != nil {
		<-prev.done
	}
	waited := make(chan struct{})
	go func() { r.c.Wait(); close(waited) }()
	select {
	case <-ctx.Done():
		return
	case <-waited:
	}
	cfg.Normalize()
	p.cfg = cfg
	s := resolve(cfg)
	if set, ok := r.c.CachedFindings(); ok && set.Key == s.key() {
		r.hand(p, set) // the same detectors and settings on the same capture: nothing to redo
		return
	}
	progress := func(done, total int) { r.progress(p, done, total) }
	if rerun {
		progress(0, len(steps))
	}
	in, ok := load(r.c)
	if !ok {
		return // closed: nothing left to set
	}
	res, err := detectCtx(ctx, in, s, progress)
	if err != nil {
		return // stopped or superseded: whoever did that set the phase
	}
	if res.scanErr != nil {
		log.Printf("pulsemap: detection: reading the packets failed (%v); not looked for: %s", res.scanErr, strings.Join(res.unread, ", "))
	}
	set := toSet(res.findings, res.omitted, s.key(), len(r.c.Flows()))
	if res.scanErr != nil { // the pane says which kinds weren't looked for, and why
		for _, name := range res.unread {
			if k, ok := engine.KindByName(name); ok {
				set.Unread = append(set.Unread, k)
			}
		}
		slices.Sort(set.Unread)
		if len(set.Unread) > 0 { // the engine wants the reason exactly when kinds are named
			set.UnreadErr = cmp.Or(oneLine(res.scanErr.Error(), 256), "unreadable")
		}
	}
	r.hand(p, set)
}

// progress says how far p is, unless it was stopped or superseded.
func (r *Run) progress(p *pass, done, total int) {
	r.mu.Lock()
	on := p.state.Load() == running
	if on {
		r.c.FindingsProgress(int64(done), int64(total))
	}
	r.mu.Unlock()
	if on {
		r.notify()
	}
}

// oneLine is s on one line, cut to at most n bytes on a rune boundary.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// hand gives set to the capture unless p was stopped or superseded meanwhile.
func (r *Run) hand(p *pass, set engine.FindingSet) {
	if !p.state.CompareAndSwap(running, setting) {
		return
	}
	if err := r.c.SetFindings(set); err != nil {
		if !errors.Is(err, engine.ErrClosed) {
			r.c.EndFindings(err) // a bug: detect built a set the engine refuses
		}
	} else {
		r.mu.Lock()
		r.served, r.have = p.cfg, true
		r.mu.Unlock()
	}
	r.notify()
}

// fail ends p with err unless it was already stopped, so a panic anywhere, even while the list
// is being set, still reaches a final phase.
func (r *Run) fail(p *pass, err error) {
	if p.state.Swap(stopped) != stopped {
		r.c.EndFindings(err)
		r.notify()
	}
}

// toSet turns the detectors' findings into what the engine stores (M3-contract §3): flows cut at
// 4,096 a finding and 1,048,576 in all (the rest counted in More), every flow kept uncut in its
// kind's flow set.
func toSet(fs []finding, omitted map[string]int, key [32]byte, nflows int) engine.FindingSet {
	kinds := len(engine.Kinds()) + 1
	set := engine.FindingSet{Key: key, Findings: make([]engine.Finding, 0, len(fs)), KindFlows: make([]engine.FlowBits, kinds), Omitted: make([]uint32, kinds)}
	words := (nflows + 63) / 64
	budget := maxSetFlows
	type list struct {
		kind  engine.FindingKind
		first *engine.FlowID
		n     int
	}
	marked := map[list]bool{} // a list findings of a kind share is marked once
	for _, f := range fs {
		k, ok := engine.KindByName(f.kind)
		if !ok {
			panic("detect: no engine kind " + f.kind)
		}
		e := engine.Finding{Kind: k, Grade: engine.Grade(f.grade), Subject: f.subject, Spans: f.spans, Proto: f.proto,
			Frames: f.frames, MACEntries: f.macEntries, MACSenders: f.macSenders, Rule: f.rule}
		if !k.Context() && len(f.members) > 0 {
			if set.KindFlows[k] == nil {
				set.KindFlows[k] = make(engine.FlowBits, words)
			}
			if l := (list{k, &f.members[0], len(f.members)}); !marked[l] {
				marked[l] = true
				for _, id := range f.members {
					set.KindFlows[k].Set(id)
				}
			}
			n := min(len(f.members), maxIDs, budget)
			e.Flows, e.More = f.members[:n], uint32(len(f.members)-n+f.more)
			budget -= n
		}
		for _, nm := range f.nums[:min(len(f.nums), maxNums)] {
			e.Numbers = append(e.Numbers, engine.Number{Key: uint16(nm.key), Value: nm.v})
		}
		set.Findings = append(set.Findings, e)
	}
	for name, n := range omitted {
		if k, ok := engine.KindByName(name); ok {
			set.Omitted[k] = uint32(n)
		}
	}
	return set
}

const maxSetFlows = 1 << 20 // flow IDs across all findings' Flows (M3-contract §3)
