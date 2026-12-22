package detect

import (
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

func TestFinishCapsAndMerges(t *testing.T) {
	var fs []finding
	for i := range 1500 { // more than a kind may keep
		fs = append(fs, finding{kind: "scan.port", grade: low, weight: int64(i),
			subject: engine.Selection{Conversations: []engine.ConversationID{engine.ConversationID(i)}}, spans: []engine.Window{{Start: 0, End: 1}}})
	}
	for range 2 { // one identity twice: merged
		fs = append(fs, finding{kind: "scan.sweep", grade: medium, subject: engine.Selection{Endpoints: []engine.EndpointID{7}},
			members: []engine.FlowID{1, 2}, spans: []engine.Window{{Start: 0, End: 5}}})
	}
	kept, omitted := finish(fs)
	ports, sweeps := 0, 0
	for _, f := range kept {
		switch f.kind {
		case "scan.port":
			ports++
			if f.weight < 500 {
				t.Fatalf("kept a light scan (weight %d) over heavier ones", f.weight)
			}
		case "scan.sweep":
			sweeps++
		}
	}
	if ports != maxPerKind || omitted["scan.port"] != 500 || sweeps != 1 {
		t.Errorf("kept %d port scans (omitted %d) and %d sweeps; want %d, 500, 1", ports, omitted["scan.port"], sweeps, maxPerKind)
	}
}

func TestMergeSpansKeepsTheLongest(t *testing.T) {
	var ws []engine.Window
	for i := range 20 {
		ws = append(ws, engine.Window{Start: 100 * timeUnit(i), End: 100*timeUnit(i) + timeUnit(i+1)})
	}
	out, more := mergeSpans(ws)
	if len(out) != maxSpans || more != 4 || out[0].End-out[0].Start != timeUnit(5) {
		t.Errorf("%d spans, %d more, first %v", len(out), more, out[0])
	}
}

func timeUnit(i int) time.Duration { return time.Duration(i) * time.Millisecond }

// One host's thousands of failing ports are one finding, so they can't push another host's out
// while the kind has room (#72).
func TestOneHostCantCrowdOutAnother(t *testing.T) {
	b := newBuilder()
	fail := func(src string, sport uint16, dst string, dport uint16, at time.Duration) {
		b.seen(b.flow(engine.ProtoTCP, src, sport, dst, dport, at, 1, 0), engine.SeenSYN, 0)
	}
	for i := range 25 {
		fail("10.5.0.1", uint16(2000+i), "10.0.0.77", 443, time.Duration(i)*time.Second)
	}
	const ports, tries = 9000, 30 // compacted twice while the pass runs
	for p := range ports {
		for i := range tries {
			fail(host("10.6", i), 4000, "10.0.0.1", uint16(1+p), time.Duration(p)*time.Second/10+time.Duration(i))
		}
	}
	in := b.done()
	fs, omitted := detect(in, resolve(Config{}))
	noisy, quiet := ofKind(in, fs, "conn.failed", "10.0.0.1"), ofKind(in, fs, "conn.failed", "10.0.0.77")
	if len(noisy) != 1 || len(quiet) != 1 || omitted["conn.failed"] != 0 {
		t.Fatalf("%d findings on the noisy host, %d on the other, %d omitted; want 1, 1, 0", len(noisy), len(quiet), omitted["conn.failed"])
	}
	if len(noisy[0].members) != ports*tries || !increasing(noisy[0].members) {
		t.Errorf("the noisy host's finding has %d flows, want all %d in order", len(noisy[0].members), ports*tries)
	}
}
