package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// The findings cache file (D196 §5): a fourth file in a kept entry, holding the set detect last
// handed SetFindings, so a reopened capture shows its findings at once. Its format is the
// engine's, versioned apart from meta; the set's Key is detect's.

const (
	findingsFn      = "findings"
	findingsTmpFn   = "findings.tmp"
	findingsMagic   = "PMFD"
	findingsVersion = 1

	findingsHead = 4 + 4 + 32 + 32 // magic, version, the capture's key, the set's key
	// A finding's fields and list lengths, and its lists at their caps but for the IDs, which are
	// bounded in all: spans, numbers, frames, MAC rows each way.
	findingFixed = 2 + 1 + 1 + 2 + 4 + 9*4
	findingMax   = findingFixed + maxSpans*16 + maxNumbers*10 + maxFindingRows*(8+4+4)
)

var errBadFindings = errors.New("damaged findings file")

// findingsBound is the largest findings file a capture with this many flows can have: every
// kind's flow set, the most findings at their largest, the most IDs. A larger one is refused unread.
func findingsBound(flows int) int64 {
	nk, words := int64(len(kindNames)), int64((flows+63)/64)
	return findingsHead + 4 + nk*(1+words*8) + 4 + nk*4 + 4 + maxFindings*findingMax + 2*maxSetIDs*4 + sha256.Size
}

// encodeFindings is the file's bytes for set s of the capture with this key.
func encodeFindings(s *FindingSet, key [32]byte) []byte {
	b := append([]byte(findingsMagic), 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(b[4:], findingsVersion)
	b = append(b, key[:]...)
	b = append(b, s.Key[:]...)
	u16 := func(v uint16) { b = binary.LittleEndian.AppendUint16(b, v) }
	u32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	u64 := func(v uint64) { b = binary.LittleEndian.AppendUint64(b, v) }
	n := func(l int) { u32(uint32(l)) }
	ids := func(v []uint32) {
		n(len(v))
		for _, id := range v {
			u32(id)
		}
	}
	n(len(s.KindFlows))
	for _, fb := range s.KindFlows {
		if fb == nil {
			b = append(b, 0)
			continue
		}
		b = append(b, 1)
		for _, w := range fb {
			u64(w)
		}
	}
	ids(s.Omitted)
	n(len(s.Findings))
	for i := range s.Findings {
		f := &s.Findings[i]
		u16(uint16(f.Kind))
		b = append(b, byte(f.Grade), byte(f.Proto))
		u16(f.Rule)
		u32(f.More)
		ids(asU32(f.Subject.Endpoints))
		ids(asU32(f.Subject.Conversations))
		ids(asU32(f.Subject.Flows))
		ids(asU32(f.Flows))
		n(len(f.Spans))
		for _, w := range f.Spans {
			u64(uint64(w.Start))
			u64(uint64(w.End))
		}
		n(len(f.Numbers))
		for _, v := range f.Numbers {
			u16(v.Key)
			u64(uint64(v.Value))
		}
		n(len(f.Frames))
		for _, v := range f.Frames {
			u64(v)
		}
		ids(f.MACEntries)
		ids(f.MACSenders)
	}
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

// asU32 views a slice of IDs as their numbers.
func asU32[T ~uint32](v []T) []uint32 {
	out := make([]uint32, len(v))
	for i, id := range v {
		out[i] = uint32(id)
	}
	return out
}

// decodeFindings reads a findings file of the capture with this key and flows flows. It checks
// the format; checkFindings then checks the set against the capture's tables.
func decodeFindings(b []byte, key [32]byte, flows int) (FindingSet, error) {
	var s FindingSet
	if len(b) < findingsHead+sha256.Size || string(b[:4]) != findingsMagic ||
		binary.LittleEndian.Uint32(b[4:8]) != findingsVersion {
		return s, errBadFindings
	}
	body, sum := b[:len(b)-sha256.Size], b[len(b)-sha256.Size:]
	if sha256.Sum256(body) != [32]byte(sum) || [32]byte(body[8:40]) != key {
		return s, errBadFindings
	}
	s.Key = [32]byte(body[40:72])
	r := &metaReader{b: body[72:]}
	nk, words := len(kindNames), (flows+63)/64
	u64 := func() uint64 { return binary.LittleEndian.Uint64(r.take(8)) }
	ids := func(capacity int) []uint32 {
		v := make([]uint32, r.count(4, capacity))
		for i := range v {
			v[i] = r.u32()
		}
		if len(v) == 0 {
			return nil
		}
		return v
	}
	if n := r.count(1, nk); n > 0 {
		s.KindFlows = make([]FlowBits, n)
		for k := range s.KindFlows {
			switch r.take(1)[0] {
			case 0:
			case 1:
				if words*8 > len(r.b) {
					return FindingSet{}, errBadFindings
				}
				fb := make(FlowBits, words)
				for i := range fb {
					fb[i] = u64()
				}
				s.KindFlows[k] = fb
			default:
				return FindingSet{}, errBadFindings
			}
		}
	}
	s.Omitted = ids(nk)
	if n := r.count(findingFixed, maxFindings); n > 0 {
		s.Findings = make([]Finding, n)
	}
	for i := range s.Findings {
		f := &s.Findings[i]
		f.Kind = FindingKind(r.u16())
		g := r.take(2)
		f.Grade, f.Proto = Grade(g[0]), Proto(g[1])
		f.Rule = r.u16()
		f.More = r.u32()
		f.Subject.Endpoints = asIDs[EndpointID](ids(maxFindingIDs))
		f.Subject.Conversations = asIDs[ConversationID](ids(maxFindingIDs))
		f.Subject.Flows = asIDs[FlowID](ids(maxFindingIDs))
		f.Flows = asIDs[FlowID](ids(maxFindingIDs))
		if n := r.count(16, maxSpans); n > 0 {
			f.Spans = make([]Window, n)
			for j := range f.Spans {
				f.Spans[j] = Window{time.Duration(u64()), time.Duration(u64())}
			}
		}
		if n := r.count(10, maxNumbers); n > 0 {
			f.Numbers = make([]Number, n)
			for j := range f.Numbers {
				f.Numbers[j] = Number{r.u16(), int64(u64())}
			}
		}
		if n := r.count(8, maxFindingRows); n > 0 {
			f.Frames = make([]uint64, n)
			for j := range f.Frames {
				f.Frames[j] = u64()
			}
		}
		f.MACEntries = ids(maxFindingRows)
		f.MACSenders = ids(maxFindingRows)
		if r.bad {
			return FindingSet{}, errBadFindings
		}
	}
	if r.bad || len(r.b) != 0 {
		return FindingSet{}, errBadFindings
	}
	return s, nil
}

// asIDs views numbers as IDs; nil stays nil.
func asIDs[T ~uint32](v []uint32) []T {
	if v == nil {
		return nil
	}
	out := make([]T, len(v))
	for i, id := range v {
		out[i] = T(id)
	}
	return out
}

// saveFindings writes the set served now to the entry's findings file, if the entry is kept, and
// says so in the findings state. It skips the write when the file already holds a set with that
// key (C5). A failed write leaves NotKept set, silently (C8). SetFindings calls it, and commit
// once the entry is renamed into place, for a set handed over while it was still being built.
func (e *entry) saveFindings(x *index) {
	e.saving.Lock()
	defer e.saving.Unlock()
	st := &x.findings
	st.mu.Lock()
	s, set, gen := st.set, st.setAt, st.state.Gen
	st.mu.Unlock()
	if !set || x.closed.Load() || len(s.Unread) > 0 { // a set with Unread is of a damaged index
		return
	}
	saved := e.onDisk && e.diskKey == s.Key
	if !saved {
		b := encodeFindings(&s, e.key)
		unlock, err := e.k.lock()
		if err != nil {
			return
		}
		dir := e.final
		if !e.kept { // still being built: commit saves it once the entry is in place
			unlock()
			return
		}
		tmp := filepath.Join(dir, findingsTmpFn)
		// No MkdirAll: an entry deleted meanwhile (Clear, eviction) isn't brought back in part.
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, filepath.Join(dir, findingsFn))
		}
		if err != nil {
			os.Remove(tmp)
			e.onDisk = false
		}
		unlock()
		if err != nil {
			return
		}
		e.onDisk, e.diskKey = true, s.Key
		e.k.evict(dir)
	}
	x.changeFindings(func(st *findingsStore) {
		if st.state.Gen == gen {
			st.state.NotKept = false
		}
	})
}

// CachedFindings returns the set in the capture's findings cache file and true, if its entry is
// kept and holds a valid one (D196 §5). Detect compares the set's Key with its own and, if they
// match, hands the set to SetFindings unchanged, which then writes nothing. A file that fails any
// check is deleted, never the index. Read whole on each call.
func (c *Capture) CachedFindings() (FindingSet, bool) {
	e, x := c.entry, c.x
	if e == nil {
		return FindingSet{}, false
	}
	e.saving.Lock()
	defer e.saving.Unlock()
	unlock, err := e.k.lock()
	if err != nil {
		return FindingSet{}, false
	}
	defer unlock()
	if !e.kept {
		return FindingSet{}, false
	}
	path := filepath.Join(e.final, findingsFn)
	info, err := os.Stat(path)
	if err != nil {
		return FindingSet{}, false
	}
	x.mu.RLock()
	closed := x.closed.Load() // release empties the tables under the write lock, after setting it
	eps, convs, flows, frames := len(x.endpoints), len(x.convs), len(x.flows), x.stats.Frames
	me, ms := x.macRows()
	x.mu.RUnlock()
	if closed {
		return FindingSet{}, false
	}
	s, err := FindingSet{}, errBadFindings
	if info.Size() <= findingsBound(flows) {
		var b []byte
		if b, err = os.ReadFile(path); err == nil {
			if s, err = decodeFindings(b, e.key, flows); err == nil {
				err = checkFindings(&s, eps, convs, flows, frames, me, ms)
			}
		}
	}
	if err != nil {
		os.Remove(path)
		e.onDisk = false
		return FindingSet{}, false
	}
	e.onDisk, e.diskKey = true, s.Key
	return s, true
}
