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
