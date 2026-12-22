package detect

import (
	"context"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// waitFinal waits until c's findings reach a final phase.
func waitFinal(t *testing.T, c *engine.Capture, changed <-chan struct{}) engine.FindingsState {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for {
		_, _, st := c.Findings()
		switch st.Phase {
		case engine.FindingsDone, engine.FindingsFailed, engine.FindingsStopped:
			return st
		}
		select {
		case <-changed:
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatalf("findings still in phase %d", st.Phase)
		}
	}
}

func openNetSmall(t *testing.T) (*engine.Capture, chan struct{}) {
	t.Helper()
	c, err := engine.Open("../../testdata/net-small.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, make(chan struct{}, 1)
}

func signal(ch chan struct{}) func() {
	return func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func TestStartOnACapture(t *testing.T) {
	c, ch := openNetSmall(t)
	r := Start(c, Config{}, signal(ch))
	st := waitFinal(t, c, ch)
	if st.Phase != engine.FindingsDone || st.Err != nil {
		t.Fatalf("phase %d, err %v; want done", st.Phase, st.Err)
	}
	list, _, _ := c.Findings()
	sweeps := 0
	for _, f := range list {
		d := Describe(f, c)
		if d.Subject == "" || d.Summary == "" {
			t.Errorf("%s: empty description %+v", f.Kind, d)
		}
		if f.Kind.String() == "scan.sweep" {
			sweeps++
		}
		if f.Kind.String() == "outlier.fan-out" {
			t.Errorf("outlier.fan-out on %s: net-small's servers answer first, but they open nothing", d.Subject)
		}
		t.Logf("%-20s %d %-28s %s", f.Kind, f.Grade, d.Subject, d.Summary)
	}
	if !HealthReliable(c) {
		t.Errorf("HealthReliable false on net-small: %+v", c.Stats())
	}
	if sweeps == 0 {
		t.Error("no scan.sweep in net-small, whose generator writes a scanner (D76)")
	}

	r.Rerun(Config{Off: []string{"scan.sweep"}})
	time.Sleep(10 * time.Millisecond)
	st = waitFinal(t, c, ch)
	list, _, _ = c.Findings()
	for _, f := range list {
		if f.Kind.String() == "scan.sweep" {
			t.Fatal("scan.sweep still found after switching it off")
		}
	}
	if st.Phase != engine.FindingsDone {
		t.Fatalf("rerun phase %d", st.Phase)
	}
}

func TestStopBeforeIndexingEnds(t *testing.T) {
	c, ch := openNetSmall(t)
	r := Start(c, Config{}, signal(ch))
	r.Stop()
	st := waitFinal(t, c, ch)
	if st.Phase != engine.FindingsStopped && st.Phase != engine.FindingsDone {
		t.Fatalf("phase %d after Stop", st.Phase)
	}
	r.Stop() // twice is harmless
}

func TestCloseDuringDetection(t *testing.T) {
	c, ch := openNetSmall(t)
	Start(c, Config{}, signal(ch))
	c.Close() // the pass must end on its own; nothing to wait for but no panic or hang
	time.Sleep(50 * time.Millisecond)
}

func TestToSetCutsFlows(t *testing.T) {
	members := make([]engine.FlowID, 5000)
	for i := range members {
		members[i] = engine.FlowID(i)
	}
	set := toSet([]finding{{kind: "scan.port", grade: high, members: members, spans: []engine.Window{{Start: 0, End: 1}}}}, map[string]int{"scan.port": 7}, [32]byte{}, 6000)
	f := set.Findings[0]
	k, _ := engine.KindByName("scan.port")
	if len(f.Flows) != maxIDs || f.More != 5000-maxIDs {
		t.Errorf("Flows %d, More %d", len(f.Flows), f.More)
	}
	for _, id := range members {
		if !set.KindFlows[k].Has(id) {
			t.Fatalf("flow %d missing from the kind's set", id)
		}
	}
	if set.Omitted[k] != 7 || len(set.KindFlows[k]) != (6000+63)/64 {
		t.Errorf("Omitted %d, %d words", set.Omitted[k], len(set.KindFlows[k]))
	}
}

func TestEveryDetectorKindIsTheEngines(t *testing.T) {
	ks := engine.Kinds()
	if len(ks) != len(detectors) {
		t.Fatalf("engine has %d kinds, detect %d", len(ks), len(detectors))
	}
	for i, k := range ks {
		if k.String() != detectors[i].Name {
			t.Errorf("kind %d: engine %q, detect %q", i, k, detectors[i].Name)
		}
	}
}

// Reopened through the index cache with the same settings, the kept set is handed back without a
// pass; other settings run one.
func TestCachedFindings(t *testing.T) {
	cache, err := engine.OpenCache(t.TempDir(), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	open := func() (*engine.Capture, chan struct{}) {
		c, err := cache.Open("../../testdata/net-small.pcapng")
		if err != nil {
			t.Fatal(err)
		}
		return c, make(chan struct{}, 1)
	}
	kinds := func(c *engine.Capture) []string {
		list, _, _ := c.Findings()
		var ks []string
		for _, f := range list {
			ks = append(ks, f.Kind.String())
		}
		return ks
	}
	c, ch := open()
	Start(c, Config{}, signal(ch))
	if st := waitFinal(t, c, ch); st.Phase != engine.FindingsDone {
		t.Fatalf("first pass: phase %d, err %v", st.Phase, st.Err)
	}
	first := kinds(c)
	deadline := time.Now().Add(10 * time.Second) // the set is written once the index entry is kept
	for _, _, st := c.Findings(); st.NotKept; _, _, st = c.Findings() {
		if time.Now().After(deadline) {
			t.Fatal("the findings were never kept")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.Close()

	c, ch = open()
	defer c.Close()
	before := passesRun.Load()
	Start(c, Config{}, signal(ch))
	st := waitFinal(t, c, ch)
	if st.Phase != engine.FindingsDone || st.NotKept {
		t.Fatalf("reopened: phase %d, not kept %v, err %v", st.Phase, st.NotKept, st.Err)
	}
	if n := passesRun.Load() - before; n != 0 {
		t.Errorf("%d passes run on a cached set", n)
	}
	if got := kinds(c); !slices.Equal(got, first) {
		t.Errorf("cached list %v, want %v", got, first)
	}

	r := Start(c, Config{Off: []string{"scan.sweep"}}, signal(ch))
	defer r.Stop()
	time.Sleep(10 * time.Millisecond)
	waitFinal(t, c, ch)
	if passesRun.Load()-before != 1 || slices.Contains(kinds(c), "scan.sweep") {
		t.Errorf("other settings: %d passes, kinds %v", passesRun.Load()-before, kinds(c))
	}
}

// A damaged block in a cached index: the record scan fails, its kinds are reported unread and
// logged, and the pass still ends done with the other detectors' findings.
func TestDamagedIndex(t *testing.T) {
	dir := t.TempDir()
	cache, err := engine.OpenCache(filepath.Join(dir, "index"), 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	c, err := cache.Open("../../testdata/net-small.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	c.Wait()
	c.Close()
	var recs string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "records" {
			recs = p
		}
		return nil
	})
	b, err := os.ReadFile(recs)
	if err != nil {
		t.Fatal(err)
	}
	b[16] ^= 0x40 // a record's time: only the block's checksum tells
	if err := os.WriteFile(recs, b, 0o600); err != nil {
		t.Fatal(err)
	}

	c, err = cache.Open("../../testdata/net-small.pcapng")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Wait()
	in, ok := load(c)
	if !ok {
		t.Fatal("tables not loaded")
	}
	res, err := detectCtx(context.Background(), in, resolve(Config{}), nil)
	if err != nil || res.scanErr == nil {
		t.Fatalf("err %v, scan error %v; want the damaged block reported", err, res.scanErr)
	}
	if !slices.Equal(res.unread, recordKinds) {
		t.Errorf("unread %v, want %v", res.unread, recordKinds)
	}
	sweeps := 0
	for _, f := range res.findings {
		if slices.Contains(recordKinds, f.kind) {
			t.Errorf("%s found from a failed scan", f.kind)
		}
		if f.kind == "scan.sweep" {
			sweeps++
		}
	}
	if sweeps == 0 {
		t.Error("the flow-table detectors' findings were lost too")
	}

	var logged strings.Builder
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	ch := make(chan struct{}, 1)
	Start(c, Config{}, signal(ch))
	if st := waitFinal(t, c, ch); st.Phase != engine.FindingsDone {
		t.Fatalf("phase %d, err %v", st.Phase, st.Err)
	}
	if !strings.Contains(logged.String(), "pulsemap: detection: reading the packets failed") {
		t.Errorf("not logged: %q", logged.String())
	}
	if _, _, st := c.Findings(); len(st.Unread) != len(recordKinds) || st.UnreadErr == "" {
		t.Errorf("state: unread %v, %q; want the %d record kinds and why", st.Unread, st.UnreadErr, len(recordKinds))
	}
}

// Stop while the pass says how far it is leaves the phase stopped, never running with no pass left
// to end it (#95).
func TestStopDuringProgress(t *testing.T) {
	c, _ := openNetSmall(t)
	for i := range 1_000 {
		p := &pass{cancel: func() {}}
		r := &Run{c: c, cur: p}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for p.state.Load() == running {
				r.progress(p, 1, 2)
			}
		}()
		for _, _, st := c.Findings(); st.Phase != engine.FindingsRunning; _, _, st = c.Findings() {
		}
		r.Stop()
		<-done
		if _, _, st := c.Findings(); st.Phase != engine.FindingsStopped {
			t.Fatalf("round %d: phase %d after Stop, want stopped", i, st.Phase)
		}
	}
}
