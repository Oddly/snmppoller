package profile

import (
	"testing"
)

func TestMatcher_LongestPrefix(t *testing.T) {
	profiles := []*Profile{
		{
			Name:         "generic",
			SysObjectIDs: []string{".1.3."},
		},
		{
			Name:         "cisco",
			SysObjectIDs: []string{".1.3.6.1.4.1.9."},
		},
		{
			Name:         "cisco-catalyst",
			SysObjectIDs: []string{".1.3.6.1.4.1.9.1.516"},
		},
	}

	m := NewMatcher(profiles)

	tests := []struct {
		sysOID   string
		wantName string
	}{
		{".1.3.6.1.4.1.9.1.516", "cisco-catalyst"},
		{".1.3.6.1.4.1.9.1.999", "cisco"},
		{".1.3.6.1.4.1.2636.1.1.1", "generic"}, // Juniper — no specific profile
	}

	for _, tt := range tests {
		p := m.Match(tt.sysOID)
		if p == nil {
			t.Fatalf("Match(%q) returned nil, want %q", tt.sysOID, tt.wantName)
		}
		if p.Name != tt.wantName {
			t.Errorf("Match(%q) = %q, want %q", tt.sysOID, p.Name, tt.wantName)
		}
	}
}

func TestMatcher_FallsBackToBuiltinGeneric(t *testing.T) {
	profiles := []*Profile{
		{
			Name:         "cisco",
			SysObjectIDs: []string{".1.3.6.1.4.1.9."},
		},
	}

	m := NewMatcher(profiles)
	p := m.Match(".1.3.6.1.4.1.2636.1.1.1") // Juniper — no specific profile
	if p == nil {
		t.Fatal("expected built-in generic profile, got nil")
	}
	if p.Name != "generic" {
		t.Errorf("expected generic profile, got %q", p.Name)
	}
	// Built-in generic should have default sensors merged in
	if len(p.Sensors) == 0 {
		t.Error("expected built-in sensors, got none")
	}
}

func TestMatcher_DefaultsMerge(t *testing.T) {
	profiles := []*Profile{
		{
			Name:       "_defaults",
			IsDefaults: true,
			Sensors: []SensorConfig{
				{Name: "sysUpTime", OID: ".1.3.6.1.2.1.1.3.0", Type: "scalar", Metric: "device.uptime"},
			},
		},
		{
			Name:         "cisco",
			SysObjectIDs: []string{".1.3.6.1.4.1.9."},
			Sensors: []SensorConfig{
				{Name: "cpmCPUTotal5min", OID: ".1.3.6.1.4.1.9.9.109.1.1.1.1.5", Type: "table", Metric: "device.cpu.utilization"},
			},
		},
	}

	m := NewMatcher(profiles)
	p := m.Match(".1.3.6.1.4.1.9.1.516")
	if p == nil {
		t.Fatal("expected profile, got nil")
	}

	// Should have defaults sensor + profile sensor
	if len(p.Sensors) != 2 {
		t.Fatalf("expected 2 sensors, got %d", len(p.Sensors))
	}
	if p.Sensors[0].Name != "sysUpTime" {
		t.Errorf("expected first sensor to be sysUpTime, got %q", p.Sensors[0].Name)
	}
	if p.Sensors[1].Name != "cpmCPUTotal5min" {
		t.Errorf("expected second sensor to be cpmCPUTotal5min, got %q", p.Sensors[1].Name)
	}
}
