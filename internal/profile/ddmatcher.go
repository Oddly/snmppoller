package profile

import "strings"

// DDMatcher selects the best Datadog profile for a given sysObjectID.
type DDMatcher struct {
	profiles []*DDProfile
}

// NewDDMatcher creates a matcher from a DDProfileStore.
func NewDDMatcher(store *DDProfileStore) *DDMatcher {
	return &DDMatcher{profiles: store.Profiles()}
}

// Match returns the best-matching profile for the given sysObjectID.
// Exact match beats wildcard. Among wildcards, longest non-wildcard prefix wins.
// Returns nil if no profile matches.
func (m *DDMatcher) Match(sysObjectID string) *DDProfile {
	var best *DDProfile
	bestLen := -1
	bestExact := false

	for _, p := range m.profiles {
		for _, pattern := range p.SysObjectID {
			exact, prefixLen := matchPattern(pattern, sysObjectID)
			if prefixLen < 0 {
				continue
			}

			// Prefer exact matches over wildcard matches.
			// Among same type, prefer longer prefix.
			if exact && !bestExact {
				best = p
				bestLen = prefixLen
				bestExact = true
			} else if exact == bestExact && prefixLen > bestLen {
				best = p
				bestLen = prefixLen
				bestExact = exact
			}
		}
	}

	return best
}

// matchPattern checks if sysObjectID matches a Datadog pattern.
// Patterns may end with ".*" for wildcard matching.
// Returns (isExact, prefixLength) where prefixLength is -1 for no match.
func matchPattern(pattern, sysObjectID string) (bool, int) {
	// Normalize: ensure leading dot for comparison
	pattern = normalizeOID(pattern)
	sysObjectID = normalizeOID(sysObjectID)

	if prefix, ok := strings.CutSuffix(pattern, ".*"); ok {
		// The sysObjectID must start with the prefix followed by a dot or be exactly the prefix
		if sysObjectID == prefix || strings.HasPrefix(sysObjectID, prefix+".") {
			return false, len(prefix)
		}
		return false, -1
	}

	// Exact match
	if sysObjectID == pattern {
		return true, len(pattern)
	}
	return false, -1
}

// normalizeOID ensures the OID has a leading dot.
func normalizeOID(oid string) string {
	if oid == "" {
		return oid
	}
	if oid[0] != '.' {
		return "." + oid
	}
	return oid
}
