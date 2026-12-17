package detect

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/GamehunterKaan/PulseMap/cmd/pmgen/cases"
	"github.com/GamehunterKaan/PulseMap/internal/engine"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// TestCases runs detection with the defaults on every pmgen case family (D190(3)) and holds it to
// the manifest, strictly: every finding listed is found, by kind, subject and time (±1 s); no near
// miss is; and a finding the manifest doesn't list fails unless graded low, which is logged.
func TestCases(t *testing.T) {
	for _, fam := range cases.Families() {
		t.Run(fam, func(t *testing.T) {
			fail := t.Errorf
			cc, err := cases.Generate(fam, 1)
			if err != nil {
				t.Fatal(err)
			}
			c := openCase(t, cc)
			var cfg Config
			for _, r := range cc.Rules {
				cfg.Watch = append(cfg.Watch, WatchRule{Name: r.Name, Filter: r.Filter, Grade: r.Grade})
			}
			cfg.Normalize()
			got := detectWith(t, c, cfg)
			subj := make([]caseSubject, len(got))
			for i, f := range got {
				subj[i] = subjectOf(c, f)
			}
			used := make([]bool, len(got))
			matches := func(e cases.Expect, i int, timed bool) bool {
				f := got[i]
				if f.Kind.String() != e.Kind || !subj[i].is(e.Subject) || (e.Proto != "" && f.Proto.String() != e.Proto) {
					return false
				}
				if e.Rule != "" && (int(f.Rule) >= len(cc.Rules) || cc.Rules[f.Rule].Name != e.Rule) {
					return false
				}
				return !timed || inTime(f.Spans, e)
			}
			for _, e := range cc.Findings {
				found := false
				for i := range got {
					if matches(e, i, true) {
						used[i], found = true, true
					}
				}
				if !found {
					fail("missing %s on %v from %s to %s", e.Kind, e.Subject, e.From, e.To)
				}
			}
			for _, e := range cc.NotFindings {
				for i := range got {
					if matches(e, i, e.From != "") {
						used[i] = true
						fail("near miss fired: %s on %v (%s): %s", e.Kind, e.Subject, e.Why, Describe(got[i], c).Summary)
					}
				}
			}
			for i, f := range got {
				if used[i] {
					continue
				}
				d := Describe(f, c)
				if f.Grade == engine.GradeLow {
					t.Logf("unlisted, low: %s on %s: %s", f.Kind, d.Subject, d.Summary)
				} else {
					fail("unlisted: %s (grade %d) on %s: %s", f.Kind, f.Grade, d.Subject, d.Summary)
				}
			}
		})
	}
}

func openCase(t *testing.T, cc *cases.Capture) *engine.Capture {
	t.Helper()
	path := filepath.Join(t.TempDir(), cc.Family+".pcap")
	fh, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriterNanos(fh)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if err := cc.Write(w); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	if cc.TableCap > 0 { // context.table-full's cases: the caps lowered while indexing
		defer engine.SetTableCapsForTest(cc.TableCap, cc.TableCap, cc.TableCap)()
	}
	c, err := engine.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if cc.TableCap > 0 {
		c.Wait()
	}
	return c
}

// caseSubject is a finding's subject as the manifest names it: addresses, ports, VLAN.
type caseSubject struct {
	addrs []string
	ports []uint16
	vlan  int
}

func (s caseSubject) is(e cases.Subject) bool {
	want := slices.Concat(e.Endpoints, e.Addresses)
	a, b := slices.Clone(s.addrs), slices.Clone(want)
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) || (e.VLAN != 0 && e.VLAN != s.vlan) {
		return false
	}
	return len(e.Ports) == 0 || slices.Equal(s.ports, e.Ports)
}

func subjectOf(c *engine.Capture, f engine.Finding) caseSubject {
	eps, convs, flows := c.Endpoints(), c.Conversations(), c.Flows()
	var s caseSubject
	addr := func(id engine.EndpointID) { s.addrs = append(s.addrs, eps[id].Addr.String()) }
	for _, e := range f.Subject.Endpoints {
		addr(e)
	}
	for _, cv := range f.Subject.Conversations {
		addr(convs[cv].A)
		addr(convs[cv].B)
	}
	for _, fl := range f.Subject.Flows {
		addr(flows[fl].A)
		addr(flows[fl].B)
		s.ports = append(s.ports, flows[fl].APort, flows[fl].BPort)
	}
	if m := c.MACs(); m != nil && len(s.addrs) == 0 {
		for _, r := range f.MACEntries {
			s.addrs = append(s.addrs, m.Entries[r].Addr.String())
			s.vlan = int(m.Entries[r].VLAN)
		}
	}
	return s
}

// inTime reports whether the finding's spans lie within the expected from–to, ±1 s.
func inTime(ws []engine.Window, e cases.Expect) bool {
	if e.From == "" || e.To == "" || len(ws) == 0 {
		return true
	}
	from, err1 := time.ParseDuration(e.From)
	to, err2 := time.ParseDuration(e.To)
	if err1 != nil || err2 != nil {
		return false
	}
	return ws[0].Start >= from-time.Second && ws[len(ws)-1].End <= to+time.Second
}
