package detect

import (
	"context"
	"strings"
	"sync/atomic"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// steps are the detectors in the order a pass runs them; context.one-way runs last so it can
// qualify the others (T3).
var steps = []func(r *run){
	func(r *run) { r.vertical("scan.port", engine.ProtoTCP) },
	func(r *run) { r.vertical("scan.udp", engine.ProtoUDP) },
	(*run).horizontal,
	(*run).repeated,
	(*run).fan,
	(*run).beacons,
	(*run).longLived,
	(*run).amplification,
	(*run).dnsVolume,
	(*run).dhcpServers,
	(*run).asymmetric,
	(*run).oddAddresses,
	(*run).ipProtos,
	(*run).conns,
	(*run).oddFlags,
	(*run).pings,
	(*run).routerAdverts,
	(*run).ttls,
	(*run).health,
	(*run).timeOrder,
	(*run).tableFull,
	(*run).records,
	(*run).macs,
	(*run).watch,
	func(r *run) {
		if r.oneWay() {
			r.qualifyOneWay()
		}
	},
}

// passesRun counts the detection passes run, for tests: a cached set must skip them.
var passesRun atomic.Int64

// detect runs every detector on in with the settings s and returns the findings in their order,
// capped (D25), with what each kind lost to the caps.
func detect(in *input, s *settings) ([]finding, map[string]int) {
	res, _ := detectCtx(context.Background(), in, s, nil)
	return res.findings, res.omitted
}

// result is a pass's outcome: the findings, what each kind lost to the caps, and the kinds the
// record scan couldn't look for because reading the packets failed (with why).
type result struct {
	findings []finding
	omitted  map[string]int
	unread   []string
	scanErr  error
}

// recordKinds are the kinds the shared record scan finds: lost together if it fails.
var recordKinds = []string{"spike.capture", "spike.protocol", "spike.endpoint", "spike.conversation", "spike.broadcast",
	"icmp-msg.burst", "icmp-msg.unreachable", "icmp-msg.redirect", "icmp-msg.time-exceeded", "header.fragments", "context.gap"}

// detectCtx is detect, stopping between detectors once ctx is done (returning its error) and
// calling progress, if set, after each.
func detectCtx(ctx context.Context, in *input, s *settings, progress func(done, total int)) (result, error) {
	passesRun.Add(1)
	r := &run{ctx: ctx, in: in, s: s}
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			return result{}, err
		}
		step(r)
		if progress != nil {
			progress(i+1, len(steps))
		}
	}
	fs, om := finish(r.out)
	for k, n := range r.dropped {
		om[k] += n
	}
	res := result{findings: fs, omitted: om, scanErr: r.scanErr}
	if r.scanErr != nil {
		for _, k := range recordKinds {
			if s.on(k) {
				res.unread = append(res.unread, k)
			}
		}
	}
	return res, nil
}

// qualifyOneWay grades scans, SYN floods and failed or half-open connections down a step when the capture
// saw one direction only, since "unanswered" then means nothing (T3).
func (r *run) qualifyOneWay() {
	for i := range r.out {
		f := &r.out[i]
		if strings.HasPrefix(f.kind, "scan.") || f.kind == "conn.half-open" || f.kind == "conn.failed" || f.kind == "conn.syn-flood" {
			f.grade = max(f.grade-1, low)
			f.nums = append(f.nums, num{nOneWay, 1})
		}
	}
}
