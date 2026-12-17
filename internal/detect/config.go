package detect

import (
	"crypto/sha256"
	"encoding/json"
	"math"
	"slices"
)

// Config is the user's overrides, kept in settings.json as "findings" (S2): a missing entry
// means the default, so better defaults reach every user. Global, not per capture.
type Config struct {
	Off        []string                      `json:"off,omitempty"`        // kind names switched off
	Thresholds map[string]map[string]float64 `json:"thresholds,omitempty"` // kind → key → value
	Watch      []WatchRule                   `json:"watch,omitempty"`      // at most maxWatch (T4)
}

// WatchRule is a filter the user saved: what it matches becomes a finding (D148(1)).
type WatchRule struct {
	Name       string `json:"name"`
	Filter     string `json:"filter"`
	Grade      string `json:"grade"` // "low", "medium" or "high"
	MinPackets int64  `json:"min_packets,omitempty"`
}

const maxWatch = 32

// Normalize drops unknown kinds and keys, clamps every value to its threshold's range (rounding
// integer ones), sorts and dedupes Off, keeps the first 32 watch rules and gives a rule with no
// valid grade "medium". One bad entry never discards the rest. It writes nothing the caller's
// Config shares (the rules are copied).
func (c *Config) Normalize() {
	off := c.Off[:0:0]
	for _, k := range c.Off {
		if _, ok := byName[k]; ok {
			off = append(off, k)
		}
	}
	slices.Sort(off)
	c.Off = slices.Compact(off)
	if len(c.Off) == 0 {
		c.Off = nil
	}

	th := map[string]map[string]float64{}
	for kind, vals := range c.Thresholds {
		i, ok := byName[kind]
		if !ok {
			continue
		}
		for key, v := range vals {
			t, ok := thresholdOf(detectors[i], key)
			if !ok || math.IsNaN(v) {
				continue
			}
			if th[kind] == nil {
				th[kind] = map[string]float64{}
			}
			th[kind][key] = t.clamp(v)
		}
	}
	c.Thresholds = th
	if len(th) == 0 {
		c.Thresholds = nil
	}

	c.Watch = slices.Clone(c.Watch[:min(len(c.Watch), maxWatch)]) // never the caller's array
	for i := range c.Watch {
		switch c.Watch[i].Grade {
		case "low", "medium", "high":
		default:
			c.Watch[i].Grade = "medium"
		}
		c.Watch[i].MinPackets = max(c.Watch[i].MinPackets, 0)
	}
}

func thresholdOf(d Detector, key string) (Threshold, bool) {
	for _, t := range d.Thresholds {
		if t.Key == key {
			return t, true
		}
	}
	return Threshold{}, false
}

func (t Threshold) clamp(v float64) float64 {
	v = min(max(v, t.Min), t.Max)
	if t.Integer {
		v = math.Round(v)
	}
	return v
}

// settings is a Config resolved against the defaults: what the detectors read.
type settings struct {
	off    map[string]bool
	values map[string]map[string]float64
	watch  []WatchRule
}

func resolve(cfg Config) *settings {
	cfg.Normalize()
	s := &settings{off: map[string]bool{}, values: map[string]map[string]float64{}, watch: cfg.Watch}
	for _, k := range cfg.Off {
		s.off[k] = true
	}
	for _, d := range detectors {
		m := map[string]float64{}
		for _, t := range d.Thresholds {
			m[t.Key] = t.Default
			if v, ok := cfg.Thresholds[d.Name][t.Key]; ok {
				m[t.Key] = v
			}
		}
		s.values[d.Name] = m
	}
	return s
}

func (s *settings) on(kind string) bool { return !s.off[kind] }

// get is a threshold's value in effect. An unknown kind or key is a bug in a detector, caught by
// the tests that run every detector.
func (s *settings) get(kind, key string) float64 {
	v, ok := s.values[kind][key]
	if !ok {
		panic("detect: no threshold " + kind + " " + key)
	}
	return v
}

// key is what cached findings were computed with (S3): Version and every setting in effect,
// defaults filled in, in the detectors' order.
func (s *settings) key() [32]byte {
	type entry struct {
		Kind   string
		On     bool
		Values []float64
	}
	es := make([]entry, len(detectors))
	for i, d := range detectors {
		es[i] = entry{Kind: d.Name, On: s.on(d.Name)}
		for _, t := range d.Thresholds {
			es[i].Values = append(es[i].Values, s.values[d.Name][t.Key])
		}
	}
	b, err := json.Marshal(struct {
		Version   int
		Detectors []entry
		Watch     []WatchRule
	}{Version, es, s.watch})
	if err != nil {
		panic(err) // plain structs of strings and finite numbers always marshal
	}
	return sha256.Sum256(b)
}
