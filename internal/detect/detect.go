package detect

import "github.com/GamehunterKaan/PulseMap/internal/engine"

// detect runs every detector on in with the settings s and returns the findings in their order,
// capped (D25), with what each kind lost to the caps.
func detect(in *input, s *settings) ([]finding, map[string]int) {
	r := &run{in: in, s: s}
	r.vertical("scan.port", engine.ProtoTCP)
	r.vertical("scan.udp", engine.ProtoUDP)
	r.horizontal()
	return finish(r.out)
}
