package detect

import (
	"math"
	"strings"
	"testing"
)

func TestDetectorsTable(t *testing.T) {
	if len(detectors) != 46 {
		t.Fatalf("%d kinds, want D192's 46", len(detectors))
	}
	for _, d := range detectors {
		fam, _, _ := strings.Cut(d.Name, ".")
		if _, ok := familyTitles[fam]; !ok {
			t.Errorf("%s: family %q has no title", d.Name, fam)
		}
		if d.Title == "" || d.Help == "" {
			t.Errorf("%s: no title or help", d.Name)
		}
		for _, th := range d.Thresholds {
			if th.Default < th.Min || th.Default > th.Max || th.clamp(th.Default) != th.Default {
				t.Errorf("%s %s: default %v outside [%v, %v]", d.Name, th.Key, th.Default, th.Min, th.Max)
			}
		}
	}
}

func TestNormalize(t *testing.T) {
	c := Config{
		Off: []string{"scan.port", "nonsense", "scan.port"},
		Thresholds: map[string]map[string]float64{
			"scan.port":  {"ports": 1e9, "seconds": 2.6, "bogus": 3, "unanswered": math.NaN()},
			"nonsense":   {"x": 1},
			"scan.sweep": {"hosts": -5},
		},
		Watch: make([]WatchRule, 40),
	}
	c.Watch[0] = WatchRule{Name: "telnet", Filter: "tcp port 23", Grade: "high", MinPackets: -3}
	c.Normalize()
	if len(c.Off) != 1 || c.Off[0] != "scan.port" {
		t.Errorf("Off = %v", c.Off)
	}
	want := map[string]map[string]float64{"scan.port": {"ports": 65535, "seconds": 3}, "scan.sweep": {"hosts": 3}}
	if len(c.Thresholds) != len(want) {
		t.Fatalf("Thresholds = %v", c.Thresholds)
	}
	for k, m := range want {
		for key, v := range m {
			if got, ok := c.Thresholds[k][key]; !ok || got != v || len(c.Thresholds[k]) != len(m) {
				t.Errorf("%s %s = %v (%v), want %v", k, key, got, c.Thresholds[k], v)
			}
		}
	}
	if len(c.Watch) != maxWatch || c.Watch[0].Grade != "high" || c.Watch[0].MinPackets != 0 || c.Watch[1].Grade != "medium" {
		t.Errorf("Watch = %d rules, first %+v, second %+v", len(c.Watch), c.Watch[0], c.Watch[1])
	}
}

func TestKey(t *testing.T) {
	base := resolve(Config{}).key()
	if resolve(Config{Thresholds: map[string]map[string]float64{"scan.port": {"ports": 20}}}).key() != base {
		t.Error("setting a default changed the key")
	}
	for _, c := range []Config{
		{Off: []string{"scan.port"}},
		{Thresholds: map[string]map[string]float64{"scan.port": {"ports": 21}}},
		{Watch: []WatchRule{{Name: "a", Filter: "tcp", Grade: "low"}}},
	} {
		if resolve(c).key() == base {
			t.Errorf("%+v kept the default key", c)
		}
	}
}
