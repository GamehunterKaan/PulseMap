package detect

import (
	"context"
	"strings"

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
	func(r *run) {
		if r.oneWay() {
			r.qualifyOneWay()
		}
	},
}

// detect runs every detector on in with the settings s and returns the findings in their order,
// capped (D25), with what each kind lost to the caps.
func detect(in *input, s *settings) ([]finding, map[string]int) {
	fs, om, _ := detectCtx(context.Background(), in, s, nil)
	return fs, om
}

// detectCtx is detect, stopping between detectors once ctx is done (returning its error) and
// calling progress, if set, after each.
func detectCtx(ctx context.Context, in *input, s *settings, progress func(done, total int)) ([]finding, map[string]int, error) {
	r := &run{ctx: ctx, in: in, s: s}
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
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
	return fs, om, nil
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
