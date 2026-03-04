package poller

import (
	"context"
	"math"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/sam/snmppoller/internal/config"
	"github.com/sam/snmppoller/internal/profile"
	"github.com/sam/snmppoller/internal/snmprec"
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
