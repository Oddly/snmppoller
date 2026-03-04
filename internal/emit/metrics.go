package emit

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	grpcinsecure "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/oddly/snmppoller/internal/config"
	"github.com/oddly/snmppoller/internal/metrics"
)

// metricsExporter is the subset of pmetricotlp.GRPCClient needed by Emitter.
// Defined here so tests can provide a mock without implementing the sealed GRPCClient interface.
type metricsExporter interface {
	Export(ctx context.Context, request pmetricotlp.ExportRequest, opts ...grpc.CallOption) (pmetricotlp.ExportResponse, error)
}

// Emitter builds pmetric.Metrics and sends them over OTLP gRPC.
type Emitter struct {
	client            metricsExporter
	conn              *grpc.ClientConn
	logger            *zap.Logger
	maxRetries        int
	retryInitialDelay time.Duration
}

func NewEmitter(endpoint string, insecureConn bool, tlsCfg *config.TLSConfig, maxRetries int, retryInitialDelay time.Duration, logger *zap.Logger) (*Emitter, error) {
	var opts []grpc.DialOption

	switch {
	case tlsCfg != nil && tlsCfg.CertFile != "" && tlsCfg.KeyFile != "":
		cert, err := tls.LoadX509KeyPair(tlsCfg.CertFile, tlsCfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading TLS cert/key: %w", err)
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{cert},
		})))
		logger.Info("OTLP using TLS", zap.String("cert", tlsCfg.CertFile))
	case insecureConn:
		opts = append(opts, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	default:
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{})))
	}

	conn, err := grpc.NewClient(endpoint, opts...)
	if err != nil {
		return nil, fmt.Errorf("connecting to OTLP endpoint %s: %w", endpoint, err)
	}

	client := pmetricotlp.NewGRPCClient(conn)

	return &Emitter{
		client:            client,
		conn:              conn,
		logger:            logger,
		maxRetries:        maxRetries,
		retryInitialDelay: retryInitialDelay,
	}, nil
}

func (e *Emitter) Close() error {
	return e.conn.Close()
}

// DeviceInfo holds device-level attributes for metric emission.
type DeviceInfo struct {
	IP          string
	SysName     string
	Vendor      string
	DeviceType  string
	ProfileName string
	SysLocation string
}

// InterfaceMetrics holds the polled data for a single interface row.
type InterfaceMetrics struct {
	Name        string
	Alias       string
	Type        string
	Speed       int64
	MTU         int64
	OperStatus  int64
	AdminStatus int64

	// Rate values — nil means not available (suppressed or invalid)
	BytesRxRate    *float64
	BytesTxRate    *float64
	PacketsRxRate  *float64
	PacketsTxRate  *float64
	ErrorsRxRate   *float64
	ErrorsTxRate   *float64
	DiscardsRxRate *float64
	DiscardsTxRate *float64
}

// SensorMetric holds the polled data for a single sensor reading.
type SensorMetric struct {
	MetricName string
	Category   string
	Index      string // for table sensors
	Labels     map[string]string
	Value      float64
}

// GenericMetric holds a single resolved metric from the Datadog profile engine.
type GenericMetric struct {
	Name       string
	Value      float64
	RateValue  *float64 // computed rate for counter types
	Type       string   // gauge, rate, monotonic_count, monotonic_count_and_rate
	Tags       map[string]string
	Index      string // row index for table metrics
	MIB        string // source MIB (e.g. "IF-MIB", "TCP-MIB") — TSDS dimension
	Table      string // source table OID — used for merge grouping, not emitted
}

// EmitDeviceMetrics sends scalar device-level metrics to the snmp.device data stream.
func (e *Emitter) EmitDeviceMetrics(ctx context.Context, device DeviceInfo, metrics []GenericMetric, pollTime time.Time) error {
	if len(metrics) == 0 {
		return nil
	}

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	setResourceAttrs(rm.Resource(), device, "snmp.device")

	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("snmppoller")
	sm.Scope().Attributes().PutStr("elastic.mapping.mode", "ecs")
	ts := pcommon.NewTimestampFromTime(pollTime)

	for _, gm := range metrics {
		addGenericMetric(sm, "snmp."+gm.Name, gm, ts)
	}

	return e.export(ctx, md)
}

// maxMetricsPerBatch limits the number of metrics per gRPC message to stay
// under the default 4 MB limit.
const maxMetricsPerBatch = 1000

// EmitGenericMetrics sends metrics to an arbitrary data stream (e.g. snmp.interface, snmp.sensor).
// Large metric sets are automatically chunked into batches to avoid exceeding gRPC message size limits.
// Metrics are assumed to be sorted by (MIB, Index); batching never splits a group of metrics that
// share the same (MIB, Index) across calls, so the OTLP→ES exporter can consolidate them into one doc.
func (e *Emitter) EmitGenericMetrics(ctx context.Context, device DeviceInfo, dataset string, metrics []GenericMetric, pollTime time.Time) error {
	if len(metrics) == 0 {
		return nil
	}

	ts := pcommon.NewTimestampFromTime(pollTime)

	for start := 0; start < len(metrics); {
		end := start + maxMetricsPerBatch
		if end > len(metrics) {
			end = len(metrics)
		}
		// Extend end to include the full (MIB, Table, Index) group — never split a row.
		for end < len(metrics) && metrics[end].MIB == metrics[end-1].MIB && metrics[end].Table == metrics[end-1].Table && metrics[end].Index == metrics[end-1].Index {
			end++
		}
		batch := metrics[start:end]

		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		setResourceAttrs(rm.Resource(), device, dataset)

		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName("snmppoller")
		sm.Scope().Attributes().PutStr("elastic.mapping.mode", "ecs")

		for _, gm := range batch {
			addGenericMetric(sm, "snmp."+gm.Name, gm, ts)
		}

		if err := e.export(ctx, md); err != nil {
			return err
		}
		start = end
	}

	return nil
}

func addGenericMetric(sm pmetric.ScopeMetrics, name string, gm GenericMetric, ts pcommon.Timestamp) {
	attrs := pcommon.NewMap()
	for k, v := range gm.Tags {
		attrs.PutStr("tag."+k, v)
	}
	if gm.Index != "" {
		attrs.PutStr("index", gm.Index)
	}
	if gm.MIB != "" {
		attrs.PutStr("mib", gm.MIB)
	}
	if gm.Table != "" {
		attrs.PutStr("table", gm.Table)
	}

	// Counter types may have both a raw value and a computed rate. To avoid
	// ES mapping conflicts (flat float vs nested object), always use .value
	// suffix for types that can produce a .rate sibling.
	if isRateCapable(gm.Type) {
		addGaugeDP(sm, name+".value", gm.Value, ts, attrs)
		if gm.RateValue != nil {
			addGaugeDP(sm, name+".rate", *gm.RateValue, ts, attrs)
		}
	} else {
		addGaugeDP(sm, name, gm.Value, ts, attrs)
	}
}

// EmitInterfaceMetrics builds a pmetric.Metrics for one device's interface poll and sends it.
func (e *Emitter) EmitInterfaceMetrics(ctx context.Context, device DeviceInfo, interfaces []InterfaceMetrics, pollTime time.Time) error {
	if len(interfaces) == 0 {
		return nil
	}

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()

	// Resource attributes
	res := rm.Resource()
	setResourceAttrs(res, device, "snmp.interface")

	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("snmppoller")
	sm.Scope().Attributes().PutStr("elastic.mapping.mode", "ecs")
	ts := pcommon.NewTimestampFromTime(pollTime)

	for _, iface := range interfaces {
		if iface.Name == "" {
			continue
		}

		// Build common attribute set for this interface
		attrs := buildInterfaceAttrs(iface)

		// Always emit status gauges
		addGaugeDP(sm, "interface.oper_status", float64(iface.OperStatus), ts, attrs)
		addGaugeDP(sm, "interface.admin_status", float64(iface.AdminStatus), ts, attrs)

		// Counter rates (only when available)
		maybeAddGaugeDP(sm, "interface.bytes.receive.rate", iface.BytesRxRate, ts, attrs)
		maybeAddGaugeDP(sm, "interface.bytes.transmit.rate", iface.BytesTxRate, ts, attrs)
		maybeAddGaugeDP(sm, "interface.packets.receive.rate", iface.PacketsRxRate, ts, attrs)
		maybeAddGaugeDP(sm, "interface.packets.transmit.rate", iface.PacketsTxRate, ts, attrs)
		maybeAddGaugeDP(sm, "interface.errors.receive.rate", iface.ErrorsRxRate, ts, attrs)
		maybeAddGaugeDP(sm, "interface.errors.transmit.rate", iface.ErrorsTxRate, ts, attrs)
		maybeAddGaugeDP(sm, "interface.discards.receive.rate", iface.DiscardsRxRate, ts, attrs)
		maybeAddGaugeDP(sm, "interface.discards.transmit.rate", iface.DiscardsTxRate, ts, attrs)
	}

	return e.export(ctx, md)
}

// EmitSensorMetrics builds a pmetric.Metrics for one device's sensor readings and sends it.
func (e *Emitter) EmitSensorMetrics(ctx context.Context, device DeviceInfo, sensors []SensorMetric, pollTime time.Time) error {
	if len(sensors) == 0 {
		return nil
	}

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()

	res := rm.Resource()
	setResourceAttrs(res, device, "snmp.sensor")

	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("snmppoller")
	sm.Scope().Attributes().PutStr("elastic.mapping.mode", "ecs")
	ts := pcommon.NewTimestampFromTime(pollTime)

	for _, sensor := range sensors {
		m := sm.Metrics().AppendEmpty()
		m.SetName(sensor.MetricName)
		g := m.SetEmptyGauge()
		dp := g.DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetDoubleValue(sensor.Value)

		// Sensor-level attributes
		dp.Attributes().PutStr("sensor.category", sensor.Category)
		if sensor.Index != "" {
			dp.Attributes().PutStr("sensor.index", sensor.Index)
		}
		for k, v := range sensor.Labels {
			dp.Attributes().PutStr(k, v)
		}
	}

	return e.export(ctx, md)
}

func (e *Emitter) export(ctx context.Context, md pmetric.Metrics) error {
	req := pmetricotlp.NewExportRequestFromMetrics(md)
	delay := e.retryInitialDelay

	var lastErr error
	for attempt := 0; attempt <= e.maxRetries; attempt++ {
		if attempt > 0 {
			e.logger.Warn("retrying OTLP export",
				zap.Int("attempt", attempt),
				zap.Duration("delay", delay),
				zap.Error(lastErr))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			delay *= 2
		}

		_, err := e.client.Export(ctx, req)
		if err == nil {
			metrics.OTLPExports.WithLabelValues("success").Inc()
			return nil
		}
		lastErr = err

		if !isRetryable(err) {
			metrics.OTLPExports.WithLabelValues("fail").Inc()
			e.logger.Error("OTLP export failed (non-retryable)", zap.Error(err))
			return err
		}
		metrics.OTLPExports.WithLabelValues("retry").Inc()
	}

	metrics.OTLPExports.WithLabelValues("fail").Inc()
	e.logger.Error("OTLP export failed after retries",
		zap.Int("attempts", e.maxRetries+1),
		zap.Error(lastErr))
	return lastErr
}

func isRetryable(err error) bool {
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	switch s.Code() {
	case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted:
		return true
	}
	return false
}

func setResourceAttrs(res pcommon.Resource, device DeviceInfo, dataset string) {
	attrs := res.Attributes()
	attrs.PutStr("device.ip", device.IP)
	name := device.SysName
	if name == "" {
		name = device.IP
	}
	attrs.PutStr("device.name", name)
	if device.Vendor != "" {
		attrs.PutStr("device.vendor", device.Vendor)
	}
	if device.DeviceType != "" {
		attrs.PutStr("device.type", device.DeviceType)
	}
	if device.ProfileName != "" {
		attrs.PutStr("device.profile", device.ProfileName)
	}
	if device.SysLocation != "" {
		attrs.PutStr("device.location", device.SysLocation)
	}
	attrs.PutStr("data_stream.dataset", dataset)
}

func buildInterfaceAttrs(iface InterfaceMetrics) pcommon.Map {
	attrs := pcommon.NewMap()
	attrs.PutStr("interface.name", iface.Name)
	if iface.Alias != "" {
		attrs.PutStr("interface.alias", iface.Alias)
	}
	if iface.Type != "" {
		attrs.PutStr("interface.type", iface.Type)
	}
	attrs.PutInt("interface.speed", iface.Speed)
	if iface.MTU > 0 {
		attrs.PutInt("interface.mtu", iface.MTU)
	}
	return attrs
}

func addGaugeDP(sm pmetric.ScopeMetrics, name string, value float64, ts pcommon.Timestamp, attrs pcommon.Map) {
	m := sm.Metrics().AppendEmpty()
	m.SetName(name)
	g := m.SetEmptyGauge()
	dp := g.DataPoints().AppendEmpty()
	dp.SetTimestamp(ts)
	dp.SetDoubleValue(value)
	attrs.CopyTo(dp.Attributes())
}

func maybeAddGaugeDP(sm pmetric.ScopeMetrics, name string, value *float64, ts pcommon.Timestamp, attrs pcommon.Map) {
	if value != nil {
		addGaugeDP(sm, name, *value, ts, attrs)
	}
}

// isRateCapable returns true for metric types that produce a .rate sibling.
func isRateCapable(metricType string) bool {
	switch metricType {
	case "rate", "monotonic_count", "monotonic_count_and_rate":
		return true
	}
	return false
}
