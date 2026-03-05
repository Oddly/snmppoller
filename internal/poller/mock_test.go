package poller

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/oddly/snmppoller/internal/emit"
	"github.com/oddly/snmppoller/internal/snmprec"
)

// MockSNMPClient implements SNMPClient backed by snmprec snapshots.
type MockSNMPClient struct {
	mu       sync.Mutex
	snapshot *snmprec.Snapshot
	target   string
}

func NewMockSNMPClient(target string, snap *snmprec.Snapshot) *MockSNMPClient {
	return &MockSNMPClient{target: target, snapshot: snap}
}

func (m *MockSNMPClient) LoadSnapshot(snap *snmprec.Snapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snapshot = snap
}

func (m *MockSNMPClient) Get(oids []string) (*gosnmp.SnmpPacket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	pkt := &gosnmp.SnmpPacket{}
	for _, oid := range oids {
		pdu, ok := m.snapshot.Get(oid)
		if !ok {
			pkt.Variables = append(pkt.Variables, gosnmp.SnmpPDU{
				Name: oid,
				Type: gosnmp.NoSuchObject,
			})
			continue
		}
		pkt.Variables = append(pkt.Variables, pdu)
	}
	return pkt, nil
}

func (m *MockSNMPClient) WalkColumn(columnOID string) (map[string]gosnmp.SnmpPDU, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshot.WalkColumn(columnOID), nil
}

func (m *MockSNMPClient) Target() string { return m.target }
func (m *MockSNMPClient) Connect() error { return nil }
func (m *MockSNMPClient) Close() error   { return nil }

// failableMockClient wraps MockSNMPClient with the ability to force Get() failures.
type failableMockClient struct {
	*MockSNMPClient
	failGet bool
}

func (f *failableMockClient) Get(oids []string) (*gosnmp.SnmpPacket, error) {
	if f.failGet {
		return nil, fmt.Errorf("simulated SNMP timeout")
	}
	return f.MockSNMPClient.Get(oids)
}

// countingMockClient wraps MockSNMPClient and counts WalkColumn calls per OID.
type countingMockClient struct {
	*MockSNMPClient
	mu        sync.Mutex
	walkCalls map[string]int
	// emptyWalkOIDs causes WalkColumn to return empty for these OID prefixes.
	emptyWalkOIDs []string
}

func newCountingMockClient(target string, snap *snmprec.Snapshot) *countingMockClient {
	return &countingMockClient{
		MockSNMPClient: NewMockSNMPClient(target, snap),
		walkCalls:      make(map[string]int),
	}
}

func (c *countingMockClient) WalkColumn(columnOID string) (map[string]gosnmp.SnmpPDU, error) {
	c.mu.Lock()
	c.walkCalls[columnOID]++
	c.mu.Unlock()

	for _, prefix := range c.emptyWalkOIDs {
		if columnOID == prefix {
			return nil, nil
		}
	}
	return c.MockSNMPClient.WalkColumn(columnOID)
}

func (c *countingMockClient) WalkCount(oid string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.walkCalls[oid]
}

// InterfaceEmitCall captures a single call to EmitInterfaceMetrics.
type InterfaceEmitCall struct {
	Device     emit.DeviceInfo
	Interfaces []emit.InterfaceMetrics
	PollTime   time.Time
}

// SensorEmitCall captures a single call to EmitSensorMetrics.
type SensorEmitCall struct {
	Device   emit.DeviceInfo
	Sensors  []emit.SensorMetric
	PollTime time.Time
}

// DeviceMetricCall captures a single call to EmitDeviceMetrics.
type DeviceMetricCall struct {
	Device   emit.DeviceInfo
	Metrics  []emit.GenericMetric
	PollTime time.Time
}

// GenericMetricCall captures a single call to EmitGenericMetrics.
type GenericMetricCall struct {
	Device   emit.DeviceInfo
	Dataset  string
	Metrics  []emit.GenericMetric
	PollTime time.Time
}

// RecordingEmitter captures metric emission calls for test assertions.
type RecordingEmitter struct {
	mu             sync.Mutex
	InterfaceCalls []InterfaceEmitCall
	SensorCalls    []SensorEmitCall
	DeviceCalls    []DeviceMetricCall
	GenericCalls   []GenericMetricCall
}

func (r *RecordingEmitter) EmitInterfaceMetrics(ctx context.Context, device emit.DeviceInfo, interfaces []emit.InterfaceMetrics, pollTime time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.InterfaceCalls = append(r.InterfaceCalls, InterfaceEmitCall{
		Device:     device,
		Interfaces: interfaces,
		PollTime:   pollTime,
	})
	return nil
}

func (r *RecordingEmitter) EmitSensorMetrics(ctx context.Context, device emit.DeviceInfo, sensors []emit.SensorMetric, pollTime time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.SensorCalls = append(r.SensorCalls, SensorEmitCall{
		Device:   device,
		Sensors:  sensors,
		PollTime: pollTime,
	})
	return nil
}

func (r *RecordingEmitter) EmitDeviceMetrics(ctx context.Context, device emit.DeviceInfo, metrics []emit.GenericMetric, pollTime time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.DeviceCalls = append(r.DeviceCalls, DeviceMetricCall{
		Device:   device,
		Metrics:  metrics,
		PollTime: pollTime,
	})
	return nil
}

func (r *RecordingEmitter) EmitGenericMetrics(ctx context.Context, device emit.DeviceInfo, dataset string, metrics []emit.GenericMetric, pollTime time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.GenericCalls = append(r.GenericCalls, GenericMetricCall{
		Device:   device,
		Dataset:  dataset,
		Metrics:  metrics,
		PollTime: pollTime,
	})
	return nil
}

func (r *RecordingEmitter) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.InterfaceCalls = nil
	r.SensorCalls = nil
	r.DeviceCalls = nil
	r.GenericCalls = nil
}

// findInterface finds the InterfaceMetrics with the given name in the last
// EmitInterfaceMetrics call. Returns error if not found.
func (r *RecordingEmitter) findInterface(name string) (emit.InterfaceMetrics, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.InterfaceCalls) == 0 {
		return emit.InterfaceMetrics{}, fmt.Errorf("no interface emit calls recorded")
	}
	last := r.InterfaceCalls[len(r.InterfaceCalls)-1]
	for _, iface := range last.Interfaces {
		if iface.Name == name {
			return iface, nil
		}
	}
	return emit.InterfaceMetrics{}, fmt.Errorf("interface %q not found in %d emitted interfaces", name, len(last.Interfaces))
}
