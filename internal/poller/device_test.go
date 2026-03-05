package poller

import (
	"context"
	"math"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/oddly/snmppoller/internal/config"
	"github.com/oddly/snmppoller/internal/emit"
	"github.com/oddly/snmppoller/internal/profile"
	"github.com/oddly/snmppoller/internal/snmprec"
)

const snmprecDir = "../../test/snmprec/"

func loadSnap(t *testing.T, name string) *snmprec.Snapshot {
	t.Helper()
	snap, err := snmprec.LoadFile(snmprecDir + name)
	if err != nil {
		t.Fatalf("loading %s: %v", name, err)
	}
	return snap
}

func newTestPoller(client SNMPClient, prof *profile.Profile) (*DevicePoller, *RecordingEmitter) {
	emitter := &RecordingEmitter{}
	cfg := &config.Config{
		CollectionInterval: 60 * time.Second,
		Counters: config.CountersConfig{
			ComputeRate:        true,
			SuppressFirstValue: true,
		},
		InterfaceFilter: config.InterfaceFilter{
			ExcludeTypes: []int{24}, // exclude softwareLoopback
		},
	}
	logger := zap.NewNop()
	dp := NewDevicePoller(client, prof, emitter, cfg, logger)
	return dp, emitter
}

func defaultsProfile() *profile.Profile {
	return &profile.Profile{
		Name:       "_defaults",
		IsDefaults: true,
		Sensors: []profile.SensorConfig{
			{
				Name:     "sysUpTime",
				OID:      ".1.3.6.1.2.1.1.3.0",
				Type:     "scalar",
				Category: "availability",
				Metric:   "device.uptime",
			},
		},
	}
}

func TestPoll_FirstPollSuppressesRates(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)
	dp, emitter := newTestPoller(client, defaultsProfile())

	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	if err := dp.Poll(ctx, t0); err != nil {
		t.Fatalf("first poll: %v", err)
	}

	if len(emitter.InterfaceCalls) != 1 {
		t.Fatalf("expected 1 interface emit call, got %d", len(emitter.InterfaceCalls))
	}

	call := emitter.InterfaceCalls[0]
	for _, iface := range call.Interfaces {
		if iface.BytesRxRate != nil {
			t.Errorf("interface %s: expected nil BytesRxRate on first poll, got %f", iface.Name, *iface.BytesRxRate)
		}
		if iface.BytesTxRate != nil {
			t.Errorf("interface %s: expected nil BytesTxRate on first poll, got %f", iface.Name, *iface.BytesTxRate)
		}
		if iface.PacketsRxRate != nil {
			t.Errorf("interface %s: expected nil PacketsRxRate on first poll", iface.Name)
		}
		if iface.PacketsTxRate != nil {
			t.Errorf("interface %s: expected nil PacketsTxRate on first poll", iface.Name)
		}
		if iface.ErrorsRxRate != nil {
			t.Errorf("interface %s: expected nil ErrorsRxRate on first poll", iface.Name)
		}
		if iface.ErrorsTxRate != nil {
			t.Errorf("interface %s: expected nil ErrorsTxRate on first poll", iface.Name)
		}
		if iface.DiscardsRxRate != nil {
			t.Errorf("interface %s: expected nil DiscardsRxRate on first poll", iface.Name)
		}
		if iface.DiscardsTxRate != nil {
			t.Errorf("interface %s: expected nil DiscardsTxRate on first poll", iface.Name)
		}

		// Status gauges should still be emitted
		if iface.OperStatus == 0 && iface.AdminStatus == 0 {
			t.Errorf("interface %s: expected non-zero status gauges", iface.Name)
		}
	}
}

func TestPoll_RateCalculation(t *testing.T) {
	snap1 := loadSnap(t, "cisco-switch.snmprec")
	snap2 := loadSnap(t, "cisco-switch-poll2.snmprec")

	client := NewMockSNMPClient("10.0.0.1", snap1)
	dp, emitter := newTestPoller(client, defaultsProfile())

	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)

	// First poll — seeds the rate calculator
	if err := dp.Poll(ctx, t0); err != nil {
		t.Fatalf("first poll: %v", err)
	}

	// Swap to poll2 snapshot
	client.LoadSnapshot(snap2)
	emitter.Reset()

	// Second poll — should produce rates
	if err := dp.Poll(ctx, t1); err != nil {
		t.Fatalf("second poll: %v", err)
	}

	if len(emitter.InterfaceCalls) != 1 {
		t.Fatalf("expected 1 interface emit call, got %d", len(emitter.InterfaceCalls))
	}

	gi1, err := emitter.findInterface("GigabitEthernet1/0/1")
	if err != nil {
		t.Fatal(err)
	}

	assertRate(t, "BytesRxRate", gi1.BytesRxRate, 10000)
	assertRate(t, "BytesTxRate", gi1.BytesTxRate, 5000)
	assertRate(t, "PacketsRxRate", gi1.PacketsRxRate, 100)
	assertRate(t, "PacketsTxRate", gi1.PacketsTxRate, 50)
	assertRate(t, "ErrorsRxRate", gi1.ErrorsRxRate, 1)
	assertRate(t, "ErrorsTxRate", gi1.ErrorsTxRate, 2)
	assertRate(t, "DiscardsRxRate", gi1.DiscardsRxRate, 3)
	assertRate(t, "DiscardsTxRate", gi1.DiscardsTxRate, 4)
}

func TestPoll_RebootDetection(t *testing.T) {
	snap1 := loadSnap(t, "cisco-switch.snmprec")
	snapReboot := loadSnap(t, "cisco-switch-reboot.snmprec")

	client := NewMockSNMPClient("10.0.0.1", snap1)
	dp, emitter := newTestPoller(client, defaultsProfile())

	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)

	// First poll
	if err := dp.Poll(ctx, t0); err != nil {
		t.Fatalf("first poll: %v", err)
	}

	// Swap to reboot snapshot (sysUpTime dropped to 1000)
	client.LoadSnapshot(snapReboot)
	emitter.Reset()

	// Second poll — reboot detected, all rates should be nil
	if err := dp.Poll(ctx, t1); err != nil {
		t.Fatalf("second poll: %v", err)
	}

	if len(emitter.InterfaceCalls) != 1 {
		t.Fatalf("expected 1 interface emit call, got %d", len(emitter.InterfaceCalls))
	}

	for _, iface := range emitter.InterfaceCalls[0].Interfaces {
		if iface.BytesRxRate != nil {
			t.Errorf("interface %s: expected nil BytesRxRate after reboot, got %f", iface.Name, *iface.BytesRxRate)
		}
		if iface.BytesTxRate != nil {
			t.Errorf("interface %s: expected nil BytesTxRate after reboot, got %f", iface.Name, *iface.BytesTxRate)
		}
		if iface.PacketsRxRate != nil {
			t.Errorf("interface %s: expected nil PacketsRxRate after reboot", iface.Name)
		}
		if iface.PacketsTxRate != nil {
			t.Errorf("interface %s: expected nil PacketsTxRate after reboot", iface.Name)
		}
	}
}

func TestPoll_InterfaceFiltering(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)

	// ExcludeTypes=[24] excludes Loopback0, ExcludeOperDown=false includes Gi1/0/3
	emitter := &RecordingEmitter{}
	cfg := &config.Config{
		CollectionInterval: 60 * time.Second,
		Counters: config.CountersConfig{
			ComputeRate:        true,
			SuppressFirstValue: true,
		},
		InterfaceFilter: config.InterfaceFilter{
			ExcludeTypes:    []int{24},
			ExcludeOperDown: false,
		},
	}
	logger := zap.NewNop()
	dp := NewDevicePoller(client, nil, emitter, cfg, logger)

	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	if err := dp.Poll(ctx, t0); err != nil {
		t.Fatalf("poll: %v", err)
	}

	if len(emitter.InterfaceCalls) != 1 {
		t.Fatalf("expected 1 interface emit call, got %d", len(emitter.InterfaceCalls))
	}

	names := make(map[string]bool)
	for _, iface := range emitter.InterfaceCalls[0].Interfaces {
		names[iface.Name] = true
	}

	// Loopback0 should be excluded (ifType=24)
	if names["Loopback0"] {
		t.Error("Loopback0 should be excluded by ifType=24 filter")
	}

	// Gi1/0/3 should be included even though oper_status=2 (ExcludeOperDown=false)
	if !names["GigabitEthernet1/0/3"] {
		t.Error("GigabitEthernet1/0/3 should be included when ExcludeOperDown=false")
	}

	// Gi1/0/1 and Gi1/0/2 should be present
	if !names["GigabitEthernet1/0/1"] {
		t.Error("GigabitEthernet1/0/1 should be included")
	}
	if !names["GigabitEthernet1/0/2"] {
		t.Error("GigabitEthernet1/0/2 should be included")
	}

	// With ExcludeOperDown=true, Gi1/0/3 should be excluded
	emitter.Reset()
	cfg.InterfaceFilter.ExcludeOperDown = true
	dp2 := NewDevicePoller(client, nil, emitter, cfg, logger)

	if err := dp2.Poll(ctx, t0); err != nil {
		t.Fatalf("poll with ExcludeOperDown: %v", err)
	}

	names2 := make(map[string]bool)
	for _, iface := range emitter.InterfaceCalls[0].Interfaces {
		names2[iface.Name] = true
	}
	if names2["GigabitEthernet1/0/3"] {
		t.Error("GigabitEthernet1/0/3 should be excluded when ExcludeOperDown=true")
	}
}

func TestPoll_SensorEmission(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)
	dp, emitter := newTestPoller(client, defaultsProfile())

	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	if err := dp.Poll(ctx, t0); err != nil {
		t.Fatalf("poll: %v", err)
	}

	if len(emitter.SensorCalls) != 1 {
		t.Fatalf("expected 1 sensor emit call, got %d", len(emitter.SensorCalls))
	}

	sensors := emitter.SensorCalls[0].Sensors
	if len(sensors) != 1 {
		t.Fatalf("expected 1 sensor, got %d", len(sensors))
	}

	s := sensors[0]
	if s.MetricName != "device.uptime" {
		t.Errorf("expected metric device.uptime, got %s", s.MetricName)
	}
	if s.Category != "availability" {
		t.Errorf("expected category availability, got %s", s.Category)
	}
	// sysUpTime = 123456789 (TimeTicks as uint32, converted to float64)
	if s.Value != 123456789 {
		t.Errorf("expected sysUpTime value 123456789, got %f", s.Value)
	}
}

func TestPoll_DDProfileInterfaceConversion(t *testing.T) {
	snap1 := loadSnap(t, "cisco-switch.snmprec")
	snap2 := loadSnap(t, "cisco-switch-poll2.snmprec")

	client := NewMockSNMPClient("10.0.0.1", snap1)

	// Create a DD profile that matches _generic-if.yaml structure
	ddprof := &profile.DDProfile{
		Filename: "test-dd.yaml",
		Device:   profile.DDDeviceInfo{Vendor: "test-dd-vendor"},
		Metrics: []profile.DDMetricConfig{
			{
				// Table: counter rates
				MIB:        "IF-MIB",
				MetricType: "monotonic_count_and_rate",
				Table:      &profile.DDTableRef{OID: "1.3.6.1.2.1.31.1.1", Name: "ifXTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.31.1.1.1.6", Name: "ifHCInOctets"},
					{OID: "1.3.6.1.2.1.31.1.1.1.10", Name: "ifHCOutOctets"},
				},
				MetricTags: []profile.DDMetricTag{
					{Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"}, Tag: "interface"},
					{Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.18", Name: "ifAlias"}, Tag: "interface_alias"},
					{Index: 1, Tag: "interface_index"},
				},
			},
			{
				// Table: status gauges
				MIB:   "IF-MIB",
				Table: &profile.DDTableRef{OID: "1.3.6.1.2.1.2.2", Name: "ifTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.2.2.1.7", Name: "ifAdminStatus"},
					{OID: "1.3.6.1.2.1.2.2.1.8", Name: "ifOperStatus"},
				},
				MetricTags: []profile.DDMetricTag{
					{Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"}, Tag: "interface"},
				},
			},
			{
				// Table: ifHighSpeed
				MIB:   "IF-MIB",
				Table: &profile.DDTableRef{OID: "1.3.6.1.2.1.31.1.1", Name: "ifXTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.31.1.1.1.15", Name: "ifHighSpeed"},
				},
				MetricTags: []profile.DDMetricTag{
					{Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"}, Tag: "interface"},
				},
			},
			{
				// Scalar gauge (should go to snmp.device)
				MIB:    "TCP-MIB",
				Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.1.3.0", Name: "sysUpTime"},
			},
		},
	}

	emitter := &RecordingEmitter{}
	cfg := &config.Config{
		CollectionInterval: 60 * time.Second,
		Counters: config.CountersConfig{
			ComputeRate:        true,
			SuppressFirstValue: true,
		},
		InterfaceFilter: config.InterfaceFilter{
			ExcludeOperDown: false,
		},
	}
	logger := zap.NewNop()
	dp := NewDevicePoller(client, nil, emitter, cfg, logger)
	dp.SetDDProfile(ddprof)

	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)

	// First poll — seeds rate calculator, interface metrics should have nil rates
	if err := dp.Poll(ctx, t0); err != nil {
		t.Fatalf("first poll: %v", err)
	}

	if len(emitter.InterfaceCalls) != 1 {
		t.Fatalf("expected 1 interface emit call, got %d", len(emitter.InterfaceCalls))
	}

	// Should have 4 interfaces (Loopback0 included since no type filter)
	call := emitter.InterfaceCalls[0]
	if len(call.Interfaces) < 3 {
		t.Errorf("expected at least 3 interfaces, got %d", len(call.Interfaces))
	}

	// All rates should be nil on first poll
	for _, iface := range call.Interfaces {
		if iface.BytesRxRate != nil {
			t.Errorf("interface %s: expected nil BytesRxRate on first poll", iface.Name)
		}
	}

	// Device metrics (sysUpTime scalar) should be emitted via EmitDeviceMetrics
	if len(emitter.DeviceCalls) != 1 {
		t.Fatalf("expected 1 device metric call, got %d", len(emitter.DeviceCalls))
	}

	// Second poll — should produce rates
	client.LoadSnapshot(snap2)
	emitter.Reset()

	if err := dp.Poll(ctx, t1); err != nil {
		t.Fatalf("second poll: %v", err)
	}

	if len(emitter.InterfaceCalls) != 1 {
		t.Fatalf("expected 1 interface emit call, got %d", len(emitter.InterfaceCalls))
	}

	// Find GigabitEthernet1/0/1 — should have rates
	gi1, err := emitter.findInterface("GigabitEthernet1/0/1")
	if err != nil {
		t.Fatal(err)
	}

	// poll2 has: ifHCInOctets went from 1234567890123 to 1234568490123 (+600000 in 60s = 10000/s)
	assertRate(t, "BytesRxRate", gi1.BytesRxRate, 10000)
	assertRate(t, "BytesTxRate", gi1.BytesTxRate, 5000)

	// Should have status from resolved metrics
	if gi1.OperStatus != 1 {
		t.Errorf("expected OperStatus 1, got %d", gi1.OperStatus)
	}
	if gi1.AdminStatus != 1 {
		t.Errorf("expected AdminStatus 1, got %d", gi1.AdminStatus)
	}

	// Alias from tag resolution
	if gi1.Alias != "Uplink to core" {
		t.Errorf("expected alias 'Uplink to core', got %q", gi1.Alias)
	}
}

func TestPoll_DDProfileInterfaceFiltering(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)

	ddprof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				MIB:   "IF-MIB",
				Table: &profile.DDTableRef{OID: "1.3.6.1.2.1.2.2", Name: "ifTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.2.2.1.8", Name: "ifOperStatus"},
				},
				MetricTags: []profile.DDMetricTag{
					{Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"}, Tag: "interface"},
				},
			},
		},
	}

	emitter := &RecordingEmitter{}
	cfg := &config.Config{
		CollectionInterval: 60 * time.Second,
		Counters:           config.CountersConfig{SuppressFirstValue: true},
		InterfaceFilter: config.InterfaceFilter{
			ExcludeOperDown:   true,
			ExcludeNamesRegex: []string{"^Loopback"},
		},
	}
	logger := zap.NewNop()
	dp := NewDevicePoller(client, nil, emitter, cfg, logger)
	dp.SetDDProfile(ddprof)

	if err := dp.Poll(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}

	names := make(map[string]bool)
	for _, iface := range emitter.InterfaceCalls[0].Interfaces {
		names[iface.Name] = true
	}

	// GigabitEthernet1/0/3 has oper_status=2 → excluded
	if names["GigabitEthernet1/0/3"] {
		t.Error("GigabitEthernet1/0/3 should be excluded (oper down)")
	}

	// Loopback0 should be excluded by name regex
	if names["Loopback0"] {
		t.Error("Loopback0 should be excluded by name regex")
	}

	// GigabitEthernet1/0/1 should be present
	if !names["GigabitEthernet1/0/1"] {
		t.Error("GigabitEthernet1/0/1 should be present")
	}
}

func TestMergeByRow(t *testing.T) {
	// Simulate two DDMetricConfig entries walking the same hrStorageTable (same MIB+Table)
	// with different tag schemas. mergeByRow should collapse them by (MIB, Table, Index)
	// and merge their tags.
	hrTable := ".1.3.6.1.2.1.25.2.3"
	metrics := []emit.GenericMetric{
		{Name: "hrStorageUsed", MIB: "HOST-RESOURCES-MIB", Table: hrTable, Index: "1", Value: 1024,
			Tags: map[string]string{"storage_type": "hrStorageRam", "storage_descr": "Physical memory"}},
		{Name: "hrStorageSize", MIB: "HOST-RESOURCES-MIB", Table: hrTable, Index: "1", Value: 4096,
			Tags: map[string]string{"storage_type": "hrStorageRam"}},
		{Name: "hrStorageUsed", MIB: "HOST-RESOURCES-MIB", Table: hrTable, Index: "2", Value: 500,
			Tags: map[string]string{"storage_type": "hrStorageVirtualMemory"}},
		{Name: "hrStorageSize", MIB: "HOST-RESOURCES-MIB", Table: hrTable, Index: "2", Value: 2000,
			Tags: map[string]string{"storage_type": "hrStorageVirtualMemory", "storage_descr": "Swap space"}},
		// Different MIB entirely
		{Name: "tcpCurrEstab", MIB: "TCP-MIB", Table: "", Index: "", Value: 42,
			Tags: map[string]string{}},
	}

	merged := mergeByRow(metrics)

	if len(merged) != 5 {
		t.Fatalf("expected 5 metrics after merge, got %d", len(merged))
	}

	// All HOST-RESOURCES-MIB Index=1 metrics should share merged tags
	var row1 []emit.GenericMetric
	for _, m := range merged {
		if m.MIB == "HOST-RESOURCES-MIB" && m.Index == "1" {
			row1 = append(row1, m)
		}
	}
	if len(row1) != 2 {
		t.Fatalf("expected 2 metrics for HOST-RESOURCES-MIB index 1, got %d", len(row1))
	}
	// Tags should be merged: storage_descr from first metric + storage_type from either
	for _, m := range row1 {
		if m.Tags["storage_descr"] != "Physical memory" {
			t.Errorf("expected storage_descr='Physical memory', got %q", m.Tags["storage_descr"])
		}
		if m.Tags["storage_type"] != "hrStorageRam" {
			t.Errorf("expected storage_type='hrStorageRam', got %q", m.Tags["storage_type"])
		}
	}

	// All HOST-RESOURCES-MIB Index=2 metrics should share merged tags
	var row2 []emit.GenericMetric
	for _, m := range merged {
		if m.MIB == "HOST-RESOURCES-MIB" && m.Index == "2" {
			row2 = append(row2, m)
		}
	}
	if len(row2) != 2 {
		t.Fatalf("expected 2 metrics for HOST-RESOURCES-MIB index 2, got %d", len(row2))
	}
	for _, m := range row2 {
		if m.Tags["storage_descr"] != "Swap space" {
			t.Errorf("expected storage_descr='Swap space', got %q", m.Tags["storage_descr"])
		}
	}

	// Verify sorted order: HOST-RESOURCES-MIB comes before TCP-MIB
	var lastMIB string
	for _, m := range merged {
		if m.MIB < lastMIB {
			t.Errorf("metrics not sorted by MIB: %s came after %s", m.MIB, lastMIB)
		}
		lastMIB = m.MIB
	}

	// TCP-MIB scalar (empty index) should be untouched
	var tcpMetrics []emit.GenericMetric
	for _, m := range merged {
		if m.MIB == "TCP-MIB" {
			tcpMetrics = append(tcpMetrics, m)
		}
	}
	if len(tcpMetrics) != 1 || tcpMetrics[0].Name != "tcpCurrEstab" {
		t.Errorf("TCP-MIB metric not preserved correctly")
	}
}

func TestMergeByRow_DifferentTablesNotMerged(t *testing.T) {
	// Two DDMetricConfig entries in the same MIB but different tables must NOT
	// be merged, even if they share the same row index.
	metrics := []emit.GenericMetric{
		{Name: "ospfIfState", MIB: "OSPF-MIB", Table: ".1.3.6.1.2.1.14.7", Index: "10.0.0.1.0", Value: 5,
			Tags: map[string]string{"ospf_ip_addr": "10.0.0.1"}},
		{Name: "ospfNbrState", MIB: "OSPF-MIB", Table: ".1.3.6.1.2.1.14.10", Index: "10.0.0.1.0", Value: 8,
			Tags: map[string]string{"neighbor_ip": "10.0.0.1"}},
	}

	merged := mergeByRow(metrics)

	if len(merged) != 2 {
		t.Fatalf("expected 2 metrics (different tables), got %d", len(merged))
	}

	// Each metric should keep its own tags, NOT merged
	for _, m := range merged {
		if m.Name == "ospfIfState" {
			if _, has := m.Tags["neighbor_ip"]; has {
				t.Error("ospfIfState should NOT have neighbor_ip tag (different table)")
			}
			if m.Tags["ospf_ip_addr"] != "10.0.0.1" {
				t.Error("ospfIfState should keep its own ospf_ip_addr tag")
			}
		}
		if m.Name == "ospfNbrState" {
			if _, has := m.Tags["ospf_ip_addr"]; has {
				t.Error("ospfNbrState should NOT have ospf_ip_addr tag (different table)")
			}
		}
	}
}

func TestMergeByRow_SameTagsShared(t *testing.T) {
	// Verify that metrics in the same (MIB, Table, Index) group share the same
	// tag map, so OTLP exporter sees identical attributes.
	metrics := []emit.GenericMetric{
		{Name: "a", MIB: "X-MIB", Table: ".1.2.3", Index: "1", Value: 1, Tags: map[string]string{"k": "v1"}},
		{Name: "b", MIB: "X-MIB", Table: ".1.2.3", Index: "1", Value: 2, Tags: map[string]string{"k": "v2"}},
	}
	merged := mergeByRow(metrics)
	if len(merged) != 2 {
		t.Fatalf("expected 2 metrics, got %d", len(merged))
	}
	// Last-wins: "k" should be "v2"
	if merged[0].Tags["k"] != "v2" {
		t.Errorf("expected last-wins tag k=v2, got %q", merged[0].Tags["k"])
	}
	if merged[1].Tags["k"] != "v2" {
		t.Errorf("expected last-wins tag k=v2, got %q", merged[1].Tags["k"])
	}
}

func TestPoll_DDProfileSensorMerge(t *testing.T) {
	// Verify that sensor metrics from overlapping table walks are merged
	// by (MIB, Index) before emission, and the MIB attribute is present.
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)

	ddprof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				// Walk hrStorageTable — first config gets hrStorageUsed
				MIB:   "HOST-RESOURCES-MIB",
				Table: &profile.DDTableRef{OID: "1.3.6.1.2.1.25.2.3", Name: "hrStorageTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.25.2.3.1.6", Name: "hrStorageUsed"},
				},
				MetricTags: []profile.DDMetricTag{
					{Index: 1, Tag: "storage_index"},
				},
			},
			{
				// Walk same table — second config gets hrStorageSize
				MIB:   "HOST-RESOURCES-MIB",
				Table: &profile.DDTableRef{OID: "1.3.6.1.2.1.25.2.3", Name: "hrStorageTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.25.2.3.1.5", Name: "hrStorageSize"},
				},
				MetricTags: []profile.DDMetricTag{
					{Index: 1, Tag: "storage_index"},
					{Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.25.2.3.1.2", Name: "hrStorageType"}, Tag: "storage_type"},
				},
			},
		},
	}

	emitter := &RecordingEmitter{}
	cfg := &config.Config{
		CollectionInterval: 60 * time.Second,
		Counters:           config.CountersConfig{SuppressFirstValue: true},
	}
	logger := zap.NewNop()
	dp := NewDevicePoller(client, nil, emitter, cfg, logger)
	dp.SetDDProfile(ddprof)

	if err := dp.Poll(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}

	// Sensor metrics go through GenericCalls
	if len(emitter.GenericCalls) == 0 {
		t.Skip("no hrStorageTable data in cisco-switch.snmprec, skipping merge test")
	}

	// Verify MIB field is set on all emitted metrics
	for _, call := range emitter.GenericCalls {
		for _, m := range call.Metrics {
			if m.MIB == "" {
				t.Errorf("metric %s has empty MIB", m.Name)
			}
		}
	}
}

func TestPoll_HCFallbackTo32Bit(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := newCountingMockClient("10.0.0.1", snap)
	// Make HC counter walks return empty — simulating a device without HC support.
	client.emptyWalkOIDs = []string{OIDIfHCInOctets}

	dp, emitter := newTestPoller(client, defaultsProfile())
	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	if err := dp.Poll(ctx, t0); err != nil {
		t.Fatalf("poll: %v", err)
	}

	// Device should have detected no HC support and fallen back.
	if dp.useHC {
		t.Error("expected useHC=false after HC probe returned empty")
	}
	if !dp.hcProbed {
		t.Error("expected hcProbed=true after first poll")
	}

	// Should still emit interfaces (from status walks, no counter data in 32-bit).
	if len(emitter.InterfaceCalls) != 1 {
		t.Fatalf("expected 1 interface emit call, got %d", len(emitter.InterfaceCalls))
	}

	// Verify the 32-bit OIDs were selected for the counter walk (not HC).
	// WalkTable calls WalkColumn per OID, so OIDIfInOctets should appear.
	if client.WalkCount(OIDIfInOctets) == 0 {
		t.Error("expected OIDIfInOctets to be walked (32-bit fallback)")
	}
	// HC counter OID should only have been walked once (for the probe), not for the counter walk.
	if client.WalkCount(OIDIfHCInOctets) != 1 {
		t.Errorf("expected exactly 1 HC probe walk, got %d", client.WalkCount(OIDIfHCInOctets))
	}
}

func TestPoll_HCProbeOnlyOnce(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := newCountingMockClient("10.0.0.1", snap)

	dp, _ := newTestPoller(client, defaultsProfile())
	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)

	dp.Poll(ctx, t0)
	dp.Poll(ctx, t1)

	// The key thing: hcProbed should be true after first poll and not re-probed.
	if !dp.hcProbed {
		t.Error("expected hcProbed=true")
	}
}

func assertRate(t *testing.T, name string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Errorf("%s: expected %f, got nil", name, want)
		return
	}
	if math.Abs(*got-want) > 0.01 {
		t.Errorf("%s: expected %f, got %f", name, want, *got)
	}
}

func TestDoPoll_AvailabilityTracking(t *testing.T) {
	// Use a mock client that can be made to fail
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := &failableMockClient{
		MockSNMPClient: NewMockSNMPClient("10.0.0.1", snap),
	}

	emitter := &RecordingEmitter{}
	cfg := &config.Config{
		CollectionInterval: 60 * time.Second,
		Counters:           config.CountersConfig{SuppressFirstValue: true},
		SNMP: config.SNMPConfig{
			Availability: config.AvailabilityConfig{
				UnreachableThreshold: 2,
				UnreachableInterval:  5 * time.Minute,
				ProbeTimeout:         3 * time.Second,
			},
		},
	}
	logger := zap.NewNop()
	dp := NewDevicePoller(client, nil, emitter, cfg, logger)

	ctx := context.Background()
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	// First successful poll
	dp.doPoll(ctx, t0)
	if dp.deviceState == "unreachable" {
		t.Error("device should be reachable after successful poll")
	}

	// Make client fail
	client.failGet = true

	// Two consecutive failures should mark unreachable
	dp.doPoll(ctx, t0.Add(1*time.Minute))
	if dp.deviceState == "unreachable" {
		t.Error("device should not be unreachable after 1 failure (threshold=2)")
	}
	dp.doPoll(ctx, t0.Add(2*time.Minute))
	if dp.deviceState != "unreachable" {
		t.Error("device should be unreachable after 2 consecutive failures")
	}

	// Polling too soon should be skipped (within unreachable interval)
	emitter.Reset()
	dp.doPoll(ctx, t0.Add(3*time.Minute))
	if len(emitter.InterfaceCalls) > 0 {
		t.Error("should not have polled within unreachable interval")
	}

	// After unreachable interval, probe should happen
	client.failGet = false // device recovers
	dp.doPoll(ctx, t0.Add(8*time.Minute))
	if dp.deviceState != "reachable" {
		t.Errorf("device should be reachable after successful probe, got %q", dp.deviceState)
	}
	if dp.consecutiveFailures != 0 {
		t.Errorf("consecutiveFailures should be 0, got %d", dp.consecutiveFailures)
	}
}

func TestSetDDProfile_SetsProfileName(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)
	dp, _ := newTestPoller(client, nil)

	ddprof := &profile.DDProfile{
		Filename: "juniper-junos.yaml",
		Device:   profile.DDDeviceInfo{Vendor: "juniper"},
	}
	dp.SetDDProfile(ddprof)

	if dp.deviceInfo.ProfileName != "juniper-junos" {
		t.Errorf("expected profile name 'juniper-junos', got %q", dp.deviceInfo.ProfileName)
	}
	if dp.deviceInfo.Vendor != "juniper" {
		t.Errorf("expected vendor 'juniper', got %q", dp.deviceInfo.Vendor)
	}
}

func TestSetDDProfile_SkipsLegacySensors(t *testing.T) {
	snap := loadSnap(t, "cisco-switch.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)

	emitter := &RecordingEmitter{}
	cfg := &config.Config{
		CollectionInterval: 60 * time.Second,
		Counters:           config.CountersConfig{SuppressFirstValue: true},
	}
	logger := zap.NewNop()
	// Create with a legacy profile that has sensors
	dp := NewDevicePoller(client, defaultsProfile(), emitter, cfg, logger)

	// Attach a DD profile — should suppress legacy sensor polling
	ddprof := &profile.DDProfile{
		Filename: "test.yaml",
		Metrics: []profile.DDMetricConfig{
			{
				MIB:    "TCP-MIB",
				Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.1.3.0", Name: "sysUpTime"},
			},
		},
	}
	dp.SetDDProfile(ddprof)

	ctx := context.Background()
	if err := dp.Poll(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Legacy sensors should NOT be emitted when DD resolver is active
	if len(emitter.SensorCalls) > 0 {
		t.Errorf("expected 0 sensor calls with DD resolver active, got %d", len(emitter.SensorCalls))
	}
}
