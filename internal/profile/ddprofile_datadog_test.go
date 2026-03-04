package profile

import (
	"testing"
)

const datadogProfilesDir = "../../profiles/datadog/"

func TestLoadAllDatadogProfiles(t *testing.T) {
	store, err := LoadDDProfiles(datadogProfilesDir)
	if err != nil {
		t.Fatal(err)
	}

	// Verify we loaded a reasonable number of files
	profiles := store.Profiles()
	t.Logf("loaded %d files, %d profiles with sysObjectIDs", len(store.byFilename), len(profiles))

	if len(store.byFilename) < 200 {
		t.Errorf("expected at least 200 files, got %d", len(store.byFilename))
	}
	if len(profiles) < 100 {
		t.Errorf("expected at least 100 profiles with sysObjectIDs, got %d", len(profiles))
	}

	// Verify some well-known profiles resolved correctly
	tests := []struct {
		filename    string
		wantMetrics bool // should have at least 1 metric after extends resolution
	}{
		{"generic-device.yaml", true},
		{"juniper-ex.yaml", true},
		{"cisco-catalyst.yaml", true},
		{"arista.yaml", true},
	}

	for _, tt := range tests {
		p := store.Get(tt.filename)
		if p == nil {
			t.Errorf("%s: not found in store", tt.filename)
			continue
		}
		if tt.wantMetrics && len(p.Metrics) == 0 {
			t.Errorf("%s: expected metrics after extends resolution, got 0", tt.filename)
		}
	}

	// Verify DDMatcher works with the full profile set
	matcher := NewDDMatcher(store)

	// Juniper EX device
	p := matcher.Match(".1.3.6.1.4.1.2636.1.1.1.2.30")
	if p == nil {
		t.Error("expected match for Juniper EX3200 sysObjectID")
	} else if p.Device.Vendor != "juniper-networks" {
		t.Errorf("expected vendor juniper-networks, got %s", p.Device.Vendor)
	}

	// Generic wildcard match (Cisco enterprise OID)
	p = matcher.Match(".1.3.6.1.4.1.9.99.99.99")
	// Should match generic-device.yaml's wildcard 1.3.6.1.4.*
	if p == nil {
		t.Error("expected match for generic Cisco OID")
	}
}
