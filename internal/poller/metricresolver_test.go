package poller

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/oddly/snmppoller/internal/profile"
	snmplib "github.com/oddly/snmppoller/internal/snmp"
)

func testDDProfile() *profile.DDProfile {
	return &profile.DDProfile{
		Filename: "test.yaml",
		Metrics: []profile.DDMetricConfig{
			{
				// Scalar gauge
				MIB:    "TCP-MIB",
				Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.6.9.0", Name: "tcpCurrEstab"},
			},
			{
				// Scalar counter
				MIB:        "TCP-MIB",
				MetricType: "monotonic_count",
				Symbol:     &profile.DDSymbol{OID: "1.3.6.1.2.1.6.5.0", Name: "tcpActiveOpens"},
			},
			{
				// Table with monotonic_count_and_rate
				MIB:        "IF-MIB",
				MetricType: "monotonic_count_and_rate",
				Table:      &profile.DDTableRef{OID: "1.3.6.1.2.1.31.1.1", Name: "ifXTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.31.1.1.1.6", Name: "ifHCInOctets"},
					{OID: "1.3.6.1.2.1.31.1.1.1.10", Name: "ifHCOutOctets"},
				},
				MetricTags: []profile.DDMetricTag{
					{
						Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"},
						Tag:    "interface",
					},
					{
						Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.18", Name: "ifAlias"},
						Tag:    "interface_alias",
					},
					{
						Index: 1,
						Tag:   "interface_index",
					},
				},
			},
			{
				// Table gauge (no interface tag → snmp.sensor)
				MIB:   "IF-MIB",
				Table: &profile.DDTableRef{OID: "1.3.6.1.2.1.2.2", Name: "ifTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.2.2.1.7", Name: "ifAdminStatus"},
					{OID: "1.3.6.1.2.1.2.2.1.8", Name: "ifOperStatus"},
				},
				MetricTags: []profile.DDMetricTag{
					{
						Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"},
						Tag:    "interface",
					},
				},
			},
		},
	}
}

func TestMetricResolver_ScalarGauge(t *testing.T) {
	snap := loadSnap(t, "resolver-test.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)
	logger := zap.NewNop()
	rates := snmplib.NewRateCalculator(true, logger)

	prof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				MIB:    "TCP-MIB",
				Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.6.9.0", Name: "tcpCurrEstab"},
			},
		},
	}

	resolver := NewMetricResolver(client, prof, rates, logger)
	results, err := resolver.Resolve(context.Background(), 123456789, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	r := results[0]
	if r.Name != "tcpCurrEstab" {
		t.Errorf("expected tcpCurrEstab, got %s", r.Name)
	}
	if r.Value != 42 {
		t.Errorf("expected value 42, got %f", r.Value)
	}
	if r.Type != "gauge" {
		t.Errorf("expected type gauge, got %s", r.Type)
	}
	if r.DataStream != "snmp.device" {
		t.Errorf("expected data stream snmp.device, got %s", r.DataStream)
	}
	if r.RateValue != nil {
		t.Errorf("expected nil rate for gauge, got %f", *r.RateValue)
	}
}

func TestMetricResolver_ScalarCounter(t *testing.T) {
	snap1 := loadSnap(t, "resolver-test.snmprec")
	snap2 := loadSnap(t, "resolver-test-poll2.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap1)
	logger := zap.NewNop()
	rates := snmplib.NewRateCalculator(true, logger)

	prof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				MIB:        "TCP-MIB",
				MetricType: "monotonic_count",
				Symbol:     &profile.DDSymbol{OID: "1.3.6.1.2.1.6.5.0", Name: "tcpActiveOpens"},
			},
		},
	}

	resolver := NewMetricResolver(client, prof, rates, logger)
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)

	// First poll — seeds rate calculator
	results, err := resolver.Resolve(context.Background(), 123456789, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].RateValue != nil {
		t.Error("expected nil rate on first poll")
	}
	if results[0].Value != 50000 {
		t.Errorf("expected raw counter value 50000, got %f", results[0].Value)
	}

	// Second poll
	client.LoadSnapshot(snap2)
	results, err = resolver.Resolve(context.Background(), 123462789, t1)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].RateValue == nil {
		t.Fatal("expected non-nil rate on second poll")
	}
	// 50600-50000 = 600 delta / 60s = 10/s
	if math.Abs(*results[0].RateValue-10) > 0.01 {
		t.Errorf("expected rate 10, got %f", *results[0].RateValue)
	}
}

func TestMetricResolver_TableWithTags(t *testing.T) {
	snap := loadSnap(t, "resolver-test.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)
	logger := zap.NewNop()
	rates := snmplib.NewRateCalculator(true, logger)

	prof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				MIB:        "IF-MIB",
				MetricType: "monotonic_count_and_rate",
				Table:      &profile.DDTableRef{OID: "1.3.6.1.2.1.31.1.1", Name: "ifXTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.31.1.1.1.6", Name: "ifHCInOctets"},
					{OID: "1.3.6.1.2.1.31.1.1.1.10", Name: "ifHCOutOctets"},
				},
				MetricTags: []profile.DDMetricTag{
					{
						Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"},
						Tag:    "interface",
					},
					{
						Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.18", Name: "ifAlias"},
						Tag:    "interface_alias",
					},
					{
						Index: 1,
						Tag:   "interface_index",
					},
				},
			},
		},
	}

	resolver := NewMetricResolver(client, prof, rates, logger)
	results, err := resolver.Resolve(context.Background(), 123456789, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// 2 interfaces × 2 metrics = 4 results
	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}

	// Check tags for interface 1
	var eth0InOctets *ResolvedMetric
	for i := range results {
		if results[i].Index == "1" && results[i].Name == "ifHCInOctets" {
			eth0InOctets = &results[i]
			break
		}
	}
	if eth0InOctets == nil {
		t.Fatal("ifHCInOctets for index 1 not found")
	}

	if eth0InOctets.Tags["interface"] != "eth0" {
		t.Errorf("expected tag interface=eth0, got %s", eth0InOctets.Tags["interface"])
	}
	if eth0InOctets.Tags["interface_alias"] != "Uplink" {
		t.Errorf("expected tag interface_alias=Uplink, got %s", eth0InOctets.Tags["interface_alias"])
	}
	// interface_index is suppressed because its value ("1") equals the row index.
	if _, has := eth0InOctets.Tags["interface_index"]; has {
		t.Errorf("expected interface_index tag to be suppressed (equals row index), but got %s", eth0InOctets.Tags["interface_index"])
	}

	if eth0InOctets.DataStream != "snmp.interface" {
		t.Errorf("expected data stream snmp.interface, got %s", eth0InOctets.DataStream)
	}

	if eth0InOctets.Value != 1000000 {
		t.Errorf("expected value 1000000, got %f", eth0InOctets.Value)
	}
}

func TestMetricResolver_TableRateCalculation(t *testing.T) {
	snap1 := loadSnap(t, "resolver-test.snmprec")
	snap2 := loadSnap(t, "resolver-test-poll2.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap1)
	logger := zap.NewNop()
	rates := snmplib.NewRateCalculator(true, logger)

	prof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				MIB:        "IF-MIB",
				MetricType: "monotonic_count_and_rate",
				Table:      &profile.DDTableRef{OID: "1.3.6.1.2.1.31.1.1", Name: "ifXTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.31.1.1.1.6", Name: "ifHCInOctets"},
				},
				MetricTags: []profile.DDMetricTag{
					{
						Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"},
						Tag:    "interface",
					},
				},
			},
		},
	}

	resolver := NewMetricResolver(client, prof, rates, logger)
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)

	// First poll
	results, _ := resolver.Resolve(context.Background(), 123456789, t0)
	for _, r := range results {
		if r.RateValue != nil {
			t.Error("expected nil rate on first poll")
		}
	}

	// Second poll
	client.LoadSnapshot(snap2)
	results, err := resolver.Resolve(context.Background(), 123462789, t1)
	if err != nil {
		t.Fatal(err)
	}

	// Find eth0 ifHCInOctets
	var eth0 *ResolvedMetric
	for i := range results {
		if results[i].Index == "1" {
			eth0 = &results[i]
			break
		}
	}
	if eth0 == nil {
		t.Fatal("eth0 ifHCInOctets not found")
	}
	if eth0.RateValue == nil {
		t.Fatal("expected non-nil rate on second poll")
	}
	// 1600000 - 1000000 = 600000 / 60 = 10000/s
	if math.Abs(*eth0.RateValue-10000) > 0.01 {
		t.Errorf("expected rate 10000, got %f", *eth0.RateValue)
	}
}

func TestMetricResolver_DataStreamClassification(t *testing.T) {
	snap := loadSnap(t, "resolver-test.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)
	logger := zap.NewNop()
	rates := snmplib.NewRateCalculator(true, logger)

	resolver := NewMetricResolver(client, testDDProfile(), rates, logger)
	results, err := resolver.Resolve(context.Background(), 123456789, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	streams := make(map[string][]string)
	for _, r := range results {
		streams[r.DataStream] = append(streams[r.DataStream], r.Name)
	}

	// Scalar metrics → snmp.device
	if _, ok := streams["snmp.device"]; !ok {
		t.Error("expected snmp.device data stream for scalar metrics")
	}

	// Table metrics with interface tag → snmp.interface
	if _, ok := streams["snmp.interface"]; !ok {
		t.Error("expected snmp.interface data stream for IF-MIB table metrics")
	}
}

func TestMetricResolver_ScaleFactor(t *testing.T) {
	snap := loadSnap(t, "resolver-test.snmprec")
	client := NewMockSNMPClient("10.0.0.1", snap)
	logger := zap.NewNop()
	rates := snmplib.NewRateCalculator(true, logger)

	prof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				MIB:    "TCP-MIB",
				Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.6.9.0", Name: "tcpCurrEstab", ScaleFactor: 0.01},
			},
		},
	}

	resolver := NewMetricResolver(client, prof, rates, logger)
	results, err := resolver.Resolve(context.Background(), 123456789, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	// 42 * 0.01 = 0.42
	if math.Abs(results[0].Value-0.42) > 0.001 {
		t.Errorf("expected 0.42, got %f", results[0].Value)
	}
}

func TestFormatPDUValue_MACAddress(t *testing.T) {
	pdu := gosnmp.SnmpPDU{
		Value: []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
	}
	got := formatPDUValue(pdu, "mac_address")
	want := "aa:bb:cc:dd:ee:ff"
	if got != want {
		t.Errorf("formatPDUValue(mac_address) = %q, want %q", got, want)
	}
}

func TestFormatPDUValue_MACAddress_WrongLength(t *testing.T) {
	pdu := gosnmp.SnmpPDU{
		Value: []byte{0xaa, 0xbb, 0xcc},
	}
	got := formatPDUValue(pdu, "mac_address")
	// Should fall through to pduToString
	if got == "" {
		t.Error("expected non-empty fallback string")
	}
}

func TestFormatPDUValue_IPv4(t *testing.T) {
	pdu := gosnmp.SnmpPDU{
		Value: []byte{10, 0, 0, 1},
	}
	got := formatPDUValue(pdu, "ip_address")
	want := "10.0.0.1"
	if got != want {
		t.Errorf("formatPDUValue(ip_address, v4) = %q, want %q", got, want)
	}
}

func TestFormatPDUValue_IPv6(t *testing.T) {
	pdu := gosnmp.SnmpPDU{
		Value: []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
	}
	got := formatPDUValue(pdu, "ip_address")
	want := "fe80::1"
	if got != want {
		t.Errorf("formatPDUValue(ip_address, v6) = %q, want %q", got, want)
	}
}

func TestFormatPDUValue_UnknownFormat(t *testing.T) {
	pdu := gosnmp.SnmpPDU{
		Value: "hello",
	}
	got := formatPDUValue(pdu, "unknown_format")
	if got != "hello" {
		t.Errorf("formatPDUValue(unknown) = %q, want %q", got, "hello")
	}
}

func TestFormatPDUValue_NoFormat(t *testing.T) {
	pdu := gosnmp.SnmpPDU{
		Value: []byte{0xaa, 0xbb},
	}
	// Empty format means default pduToString
	got := formatPDUValue(pdu, "")
	if got == "" {
		t.Error("expected non-empty fallback string")
	}
}

func TestMetricResolver_TagCacheTTL(t *testing.T) {
	snap := loadSnap(t, "resolver-test.snmprec")
	client := newCountingMockClient("10.0.0.1", snap)
	logger := zap.NewNop()
	rates := snmplib.NewRateCalculator(true, logger)

	prof := &profile.DDProfile{
		Metrics: []profile.DDMetricConfig{
			{
				MIB:   "IF-MIB",
				Table: &profile.DDTableRef{OID: "1.3.6.1.2.1.31.1.1", Name: "ifXTable"},
				Symbols: []profile.DDSymbol{
					{OID: "1.3.6.1.2.1.31.1.1.1.6", Name: "ifHCInOctets"},
				},
				MetricTags: []profile.DDMetricTag{
					{Symbol: &profile.DDSymbol{OID: "1.3.6.1.2.1.31.1.1.1.1", Name: "ifName"}, Tag: "interface"},
				},
			},
		},
	}

	resolver := NewMetricResolver(client, prof, rates, logger)
	resolver.tagCacheTTL = 5 * time.Minute

	tagOID := ".1.3.6.1.2.1.31.1.1.1.1" // ifName

	// First resolve — should walk the tag column.
	t0 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	resolver.Resolve(context.Background(), 100, t0)
	walkCount1 := client.WalkCount(tagOID)
	if walkCount1 == 0 {
		t.Fatal("expected at least 1 walk of tag column on first resolve")
	}

	// Second resolve within TTL — should NOT re-walk the tag column.
	t1 := t0.Add(2 * time.Minute) // within 5m TTL
	resolver.Resolve(context.Background(), 200, t1)
	walkCount2 := client.WalkCount(tagOID)
	if walkCount2 != walkCount1 {
		t.Errorf("expected tag column walk count to stay at %d within TTL, got %d", walkCount1, walkCount2)
	}

	// Third resolve after TTL expiry — should re-walk.
	t2 := t0.Add(6 * time.Minute) // past 5m TTL
	resolver.Resolve(context.Background(), 300, t2)
	walkCount3 := client.WalkCount(tagOID)
	if walkCount3 <= walkCount2 {
		t.Errorf("expected tag column to be re-walked after TTL, walk count stayed at %d", walkCount3)
	}
}
