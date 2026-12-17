package detect

import (
	"strings"

	"github.com/GamehunterKaan/PulseMap/internal/engine"
)

// detect runs every detector on in with the settings s and returns the findings in their order,
// capped (D25), with what each kind lost to the caps.
func detect(in *input, s *settings) ([]finding, map[string]int) {
	r := &run{in: in, s: s}
	r.vertical("scan.port", engine.ProtoTCP)
	r.vertical("scan.udp", engine.ProtoUDP)
	r.horizontal()
	r.repeated()
	r.fan()
	r.beacons()
	r.longLived()
	r.amplification()
	r.dnsVolume()
	r.dhcpServers()
	r.asymmetric()
	r.oddAddresses()
	r.ipProtos()
	r.tableFull()
	if r.oneWay() {
		r.qualifyOneWay()
	}
	return finish(r.out)
}

// qualifyOneWay grades scans and failed or half-open connections down a step when the capture
// saw one direction only, since "unanswered" then means nothing (T3).
func (r *run) qualifyOneWay() {
	for i := range r.out {
		f := &r.out[i]
		if strings.HasPrefix(f.kind, "scan.") || f.kind == "conn.half-open" || f.kind == "conn.failed" {
			f.grade = max(f.grade-1, low)
			f.nums = append(f.nums, num{nOneWay, 1})
		}
	}
}
