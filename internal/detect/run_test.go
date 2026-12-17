package detect

import (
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
