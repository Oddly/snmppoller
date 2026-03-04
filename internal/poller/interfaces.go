package poller

import (
	"context"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/oddly/snmppoller/internal/emit"
)

// SNMPClient abstracts the SNMP operations needed by DevicePoller.
type SNMPClient interface {
	Get(oids []string) (*gosnmp.SnmpPacket, error)
	WalkColumn(columnOID string) (map[string]gosnmp.SnmpPDU, error)
	Target() string
	Connect() error
	Close() error
}

// MetricEmitter abstracts metric emission for DevicePoller.
type MetricEmitter interface {
	EmitInterfaceMetrics(ctx context.Context, device emit.DeviceInfo, interfaces []emit.InterfaceMetrics, pollTime time.Time) error
	EmitSensorMetrics(ctx context.Context, device emit.DeviceInfo, sensors []emit.SensorMetric, pollTime time.Time) error
	EmitDeviceMetrics(ctx context.Context, device emit.DeviceInfo, metrics []emit.GenericMetric, pollTime time.Time) error
	EmitGenericMetrics(ctx context.Context, device emit.DeviceInfo, dataset string, metrics []emit.GenericMetric, pollTime time.Time) error
}
