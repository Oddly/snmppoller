package profile

import (
	"testing"

	"gopkg.in/yaml.v3"
)

const testProfilesDir = "../../test/ddprofiles/"
const testCycleDir = "../../test/ddprofiles-cycle/"

func TestSysObjectID_UnmarshalString(t *testing.T) {
	input := `sysobjectid: 1.3.6.1.4.1.9999.1`
	var p DDProfile
	if err := yaml.Unmarshal([]byte(input), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.SysObjectID) != 1 || p.SysObjectID[0] != "1.3.6.1.4.1.9999.1" {
		t.Errorf("expected single OID, got %v", p.SysObjectID)
	}
}

func TestSysObjectID_UnmarshalList(t *testing.T) {
	input := `
sysobjectid:
  - 1.3.6.1.4.1.9999.1
  - 1.3.6.1.4.1.9999.2.*
`
	var p DDProfile
	if err := yaml.Unmarshal([]byte(input), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.SysObjectID) != 2 {
		t.Fatalf("expected 2 OIDs, got %d", len(p.SysObjectID))
	}
	if p.SysObjectID[1] != "1.3.6.1.4.1.9999.2.*" {
		t.Errorf("expected wildcard OID, got %s", p.SysObjectID[1])
	}
}

func TestLoadDDProfiles(t *testing.T) {
	store, err := LoadDDProfiles(testProfilesDir)
	if err != nil {
		t.Fatal(err)
	}

	// Should have loaded all 5 files
	if len(store.byFilename) != 5 {
		t.Errorf("expected 5 files loaded, got %d", len(store.byFilename))
	}

	// test-device.yaml should have resolved extends
	td := store.Get("test-device.yaml")
	if td == nil {
		t.Fatal("test-device.yaml not found")
	}

	// Should have metrics from _generic-if.yaml (2) + _generic-tcp.yaml (2) = 4
	if len(td.Metrics) != 4 {
		t.Errorf("expected 4 metrics from extends, got %d", len(td.Metrics))
	}

	// Should have metric_tags from _base.yaml
	if len(td.MetricTags) != 1 {
		t.Errorf("expected 1 global metric_tag from _base, got %d", len(td.MetricTags))
	}

	// Device vendor from child
	if td.Device.Vendor != "test-vendor" {
		t.Errorf("expected vendor test-vendor, got %s", td.Device.Vendor)
	}

	// Metadata should have device fields merged: name, description, location from _base + type from child
	if td.Metadata.Device == nil {
		t.Fatal("expected device metadata")
	}
	if len(td.Metadata.Device.Fields) != 4 {
		t.Errorf("expected 4 device metadata fields, got %d", len(td.Metadata.Device.Fields))
	}
	if f, ok := td.Metadata.Device.Fields["type"]; !ok || f.Value != "router" {
		t.Errorf("expected type=router, got %v", td.Metadata.Device.Fields["type"])
	}
}

func TestLoadDDProfiles_ExtendsResolution(t *testing.T) {
	store, err := LoadDDProfiles(testProfilesDir)
	if err != nil {
		t.Fatal(err)
	}

	// test-specific.yaml extends _base.yaml, should have 1 own metric + _base's metric_tags
	ts := store.Get("test-specific.yaml")
	if ts == nil {
		t.Fatal("test-specific.yaml not found")
	}
	if len(ts.Metrics) != 1 {
		t.Errorf("expected 1 metric, got %d", len(ts.Metrics))
	}
	if ts.Metrics[0].Symbol == nil || ts.Metrics[0].Symbol.Name != "specificGauge" {
		t.Errorf("expected specificGauge metric")
	}
	if ts.Metrics[0].Symbol.ScaleFactor != 0.1 {
		t.Errorf("expected scale_factor 0.1, got %f", ts.Metrics[0].Symbol.ScaleFactor)
	}
}

func TestLoadDDProfiles_CycleDetection(t *testing.T) {
	_, err := LoadDDProfiles(testCycleDir)
	if err == nil {
		t.Fatal("expected cycle detection error")
	}
	t.Logf("got expected error: %v", err)
}

func TestDDMatcher_ExactMatch(t *testing.T) {
	store, err := LoadDDProfiles(testProfilesDir)
	if err != nil {
		t.Fatal(err)
	}
	matcher := NewDDMatcher(store)

	// test-specific.yaml has exact match for 1.3.6.1.4.1.9999.2.5
	p := matcher.Match(".1.3.6.1.4.1.9999.2.5")
	if p == nil {
		t.Fatal("expected a match")
	}
	if p.Device.Vendor != "specific-vendor" {
		t.Errorf("expected specific-vendor, got %s", p.Device.Vendor)
	}
}

func TestDDMatcher_WildcardMatch(t *testing.T) {
	store, err := LoadDDProfiles(testProfilesDir)
	if err != nil {
		t.Fatal(err)
	}
	matcher := NewDDMatcher(store)

	// 1.3.6.1.4.1.9999.2.99 should match test-device.yaml's wildcard 1.3.6.1.4.1.9999.2.*
	p := matcher.Match(".1.3.6.1.4.1.9999.2.99")
	if p == nil {
		t.Fatal("expected a match")
	}
	if p.Device.Vendor != "test-vendor" {
		t.Errorf("expected test-vendor, got %s", p.Device.Vendor)
	}
}

func TestDDMatcher_ExactBeatsWildcard(t *testing.T) {
	store, err := LoadDDProfiles(testProfilesDir)
	if err != nil {
		t.Fatal(err)
	}
	matcher := NewDDMatcher(store)

	// 1.3.6.1.4.1.9999.2.5 matches both:
	// - test-device.yaml wildcard 1.3.6.1.4.1.9999.2.*
	// - test-specific.yaml exact 1.3.6.1.4.1.9999.2.5
	// Exact should win
	p := matcher.Match(".1.3.6.1.4.1.9999.2.5")
	if p == nil {
		t.Fatal("expected a match")
	}
	if p.Device.Vendor != "specific-vendor" {
		t.Errorf("expected specific-vendor (exact match wins), got %s", p.Device.Vendor)
	}
}

func TestDDMatcher_NoMatch(t *testing.T) {
	store, err := LoadDDProfiles(testProfilesDir)
	if err != nil {
		t.Fatal(err)
	}
	matcher := NewDDMatcher(store)

	p := matcher.Match(".1.3.6.1.4.1.8888.1.1")
	if p != nil {
		t.Errorf("expected no match, got %s", p.Filename)
	}
}

func TestDDMatcher_NormalizeOID(t *testing.T) {
	store, err := LoadDDProfiles(testProfilesDir)
	if err != nil {
		t.Fatal(err)
	}
	matcher := NewDDMatcher(store)

	// Match with and without leading dot
	p1 := matcher.Match("1.3.6.1.4.1.9999.1")
	p2 := matcher.Match(".1.3.6.1.4.1.9999.1")
	if p1 == nil || p2 == nil {
		t.Fatal("expected matches with and without leading dot")
	}
	if p1.Filename != p2.Filename {
		t.Errorf("mismatched profiles: %s vs %s", p1.Filename, p2.Filename)
	}
}

func TestDDMetricConfig_IsScalar(t *testing.T) {
	scalar := DDMetricConfig{Symbol: &DDSymbol{OID: "1.2.3", Name: "foo"}}
	if !scalar.IsScalar() {
		t.Error("expected IsScalar=true for symbol-only config")
	}

	table := DDMetricConfig{
		Table:   &DDTableRef{OID: "1.2.3", Name: "fooTable"},
		Symbols: []DDSymbol{{OID: "1.2.3.1", Name: "bar"}},
	}
	if table.IsScalar() {
		t.Error("expected IsScalar=false for table config")
	}
}
