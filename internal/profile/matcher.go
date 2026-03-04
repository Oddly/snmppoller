package profile

import (
	"sort"
	"strings"
)

// Matcher selects profiles by sysObjectID longest-prefix match.
type Matcher struct {
	profiles []*Profile
	defaults *Profile // _defaults.yaml sensors merged into every match
}

// NewMatcher creates a Matcher from loaded profiles.
// If profiles is nil or empty, uses the built-in generic profile.
func NewMatcher(profiles []*Profile) *Matcher {
	m := &Matcher{}

	for _, p := range profiles {
		if p.IsDefaults {
			m.defaults = p
		} else {
			m.profiles = append(m.profiles, p)
		}
	}

	// If no external defaults loaded, use built-in sensors as defaults
	if m.defaults == nil {
		m.defaults = &Profile{
			Name:       "_defaults",
			IsDefaults: true,
			Sensors:    BuiltinSensors(),
		}
	}

	// If no profiles loaded at all, add the built-in generic
	if len(m.profiles) == 0 {
		m.profiles = append(m.profiles, BuiltinGeneric())
	}

	// Sort profiles so longer sysObjectID prefixes come first
	sort.Slice(m.profiles, func(i, j int) bool {
		maxI := maxPrefixLen(m.profiles[i].SysObjectIDs)
		maxJ := maxPrefixLen(m.profiles[j].SysObjectIDs)
		return maxI > maxJ
	})

	return m
}

// Match returns the best profile for the given sysObjectID.
// Uses longest-prefix matching. Returns nil if no profile matches.
func (m *Matcher) Match(sysObjectID string) *Profile {
	var best *Profile
	bestLen := 0

	for _, p := range m.profiles {
		for _, prefix := range p.SysObjectIDs {
			if strings.HasPrefix(sysObjectID, prefix) && len(prefix) > bestLen {
				best = p
				bestLen = len(prefix)
			}
		}
	}

	if best == nil {
		// Should not happen since built-in generic matches ".1.3.",
		// but return a safe fallback just in case.
		best = BuiltinGeneric()
	}

	// Merge defaults sensors into the matched profile
	merged := *best
	merged.Sensors = append(append([]SensorConfig{}, m.defaults.Sensors...), best.Sensors...)
	return &merged
}

func maxPrefixLen(prefixes []string) int {
	max := 0
	for _, p := range prefixes {
		if len(p) > max {
			max = len(p)
		}
	}
	return max
}
