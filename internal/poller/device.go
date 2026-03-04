package poller

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/sam/snmppoller/internal/config"
	"github.com/sam/snmppoller/internal/emit"
	"github.com/sam/snmppoller/internal/profile"
	snmplib "github.com/sam/snmppoller/internal/snmp"
)

// Well-known OIDs
const (
	OIDSysUpTime    = ".1.3.6.1.2.1.1.3.0"
	OIDSysName      = ".1.3.6.1.2.1.1.5.0"
	OIDSysLocation  = ".1.3.6.1.2.1.1.6.0"
	OIDSysObjectID  = ".1.3.6.1.2.1.1.2.0"

	OIDIfName       = ".1.3.6.1.2.1.31.1.1.1.1"
	OIDIfAlias      = ".1.3.6.1.2.1.31.1.1.1.18"
	OIDIfType       = ".1.3.6.1.2.1.2.2.1.3"
	OIDIfHighSpeed  = ".1.3.6.1.2.1.31.1.1.1.15"
	OIDIfMtu        = ".1.3.6.1.2.1.2.2.1.4"

	OIDIfOperStatus  = ".1.3.6.1.2.1.2.2.1.8"
	OIDIfAdminStatus = ".1.3.6.1.2.1.2.2.1.7"

	OIDIfHCInOctets    = ".1.3.6.1.2.1.31.1.1.1.6"
	OIDIfHCOutOctets   = ".1.3.6.1.2.1.31.1.1.1.10"
	OIDIfHCInUcastPkts = ".1.3.6.1.2.1.31.1.1.1.7"
	OIDIfHCOutUcastPkts = ".1.3.6.1.2.1.31.1.1.1.11"
	OIDIfInErrors      = ".1.3.6.1.2.1.2.2.1.14"
	OIDIfOutErrors     = ".1.3.6.1.2.1.2.2.1.20"
	OIDIfInDiscards    = ".1.3.6.1.2.1.2.2.1.13"
	OIDIfOutDiscards   = ".1.3.6.1.2.1.2.2.1.19"

	OIDIfCounterDiscontinuityTime = ".1.3.6.1.2.1.31.1.1.1.19"
)

// DevicePoller runs the poll loop for a single device.
type DevicePoller struct {
	client  SNMPClient
	profile *profile.Profile
	rates   *snmplib.RateCalculator
	emitter MetricEmitter
	config  *config.Config
	logger  *zap.Logger

	// Cached device info
	deviceInfo emit.DeviceInfo

	// Cached interface labels (refreshed on first poll and periodically)
	ifLabels map[string]*InterfaceLabels

	// Datadog profile-driven metric resolver (nil when using legacy mode)
	resolver *MetricResolver
}

// InterfaceLabels caches the label columns for an interface.
type InterfaceLabels struct {
	Name      string
	Alias     string
	Type      string
	Speed     int64
	MTU       int64
}

func NewDevicePoller(
	client SNMPClient,
	prof *profile.Profile,
	emitter MetricEmitter,
	cfg *config.Config,
	logger *zap.Logger,
) *DevicePoller {
	return &DevicePoller{
		client:  client,
		profile: prof,
		rates:   snmplib.NewRateCalculator(cfg.Counters.SuppressFirstValue, logger),
		emitter: emitter,
		config:  cfg,
		logger:  logger.With(zap.String("device", client.Target())),
	}
}

// SetDDProfile enables profile-driven metric collection using a Datadog profile.
// Must be called before Run/Poll. When set, the resolver runs after the legacy
// interface/sensor path and emits additional metrics.
func (p *DevicePoller) SetDDProfile(ddprof *profile.DDProfile) {
	p.resolver = NewMetricResolver(p.client, ddprof, p.rates, p.logger)

	// Populate device info from profile metadata
	if ddprof.Device.Vendor != "" {
		p.deviceInfo.Vendor = ddprof.Device.Vendor
	}
	if ddprof.Metadata.Device != nil {
		if f, ok := ddprof.Metadata.Device.Fields["type"]; ok && f.Value != "" {
			p.deviceInfo.DeviceType = f.Value
		}
	}
}

// Run starts the polling loop. Blocks until ctx is cancelled.
func (p *DevicePoller) Run(ctx context.Context) {
	ticker := time.NewTicker(p.config.CollectionInterval)
	defer ticker.Stop()

	// Poll immediately on start
	if err := p.Poll(ctx, time.Now()); err != nil {
		p.logger.Error("poll failed", zap.Error(err))
	}

	for {
		select {
		case <-ctx.Done():
			p.logger.Info("stopping device poller")
			return
		case <-ticker.C:
			if err := p.Poll(ctx, time.Now()); err != nil {
				p.logger.Error("poll failed", zap.Error(err))
			}
		}
	}
}

// Poll executes a single poll cycle. The caller controls the timestamp for
// deterministic testing of rate computation.
func (p *DevicePoller) Poll(ctx context.Context, now time.Time) error {
	pollTime := now

	// 1. GET sysUpTime
	sysUpTime, err := p.getSysUpTime()
	if err != nil {
		return fmt.Errorf("getting sysUpTime: %w", err)
	}

	// 2. Walk ifOperStatus and ifAdminStatus
	operStatus, err := p.client.WalkColumn(OIDIfOperStatus)
	if err != nil {
		return fmt.Errorf("walking ifOperStatus: %w", err)
	}
	adminStatus, err := p.client.WalkColumn(OIDIfAdminStatus)
	if err != nil {
		return fmt.Errorf("walking ifAdminStatus: %w", err)
	}

	// 3. Get the set of interface indices, apply filters
	indices := make(map[string]bool)
	for idx := range operStatus {
		indices[idx] = true
	}

	// 4. Cache labels on first poll
	if p.ifLabels == nil {
		if err := p.cacheLabels(indices); err != nil {
			return fmt.Errorf("caching interface labels: %w", err)
		}
		// Also cache device info from system scalars
		p.cacheDeviceInfo()
	}

	// 5. Filter interfaces
	filtered := p.filterInterfaces(indices, operStatus)

	// 6. Walk counter columns for active interfaces
	counterOIDs := []string{
		OIDIfHCInOctets, OIDIfHCOutOctets,
		OIDIfHCInUcastPkts, OIDIfHCOutUcastPkts,
		OIDIfInErrors, OIDIfOutErrors,
		OIDIfInDiscards, OIDIfOutDiscards,
	}
	counters, err := snmplib.WalkTable(p.client, counterOIDs)
	if err != nil {
		return fmt.Errorf("walking counter columns: %w", err)
	}

	// Walk ifCounterDiscontinuityTime
	discontTimes, err := p.client.WalkColumn(OIDIfCounterDiscontinuityTime)
	if err != nil {
		p.logger.Warn("could not walk ifCounterDiscontinuityTime, ignoring", zap.Error(err))
		discontTimes = make(map[string]gosnmp.SnmpPDU)
	}

	// 7. Build interface metrics
	var ifaceMetrics []emit.InterfaceMetrics
	for _, idx := range filtered {
		labels := p.ifLabels[idx]
		if labels == nil {
			continue
		}

		oper := pduToInt64(operStatus[idx])
		admin := pduToInt64(adminStatus[idx])
		discontTime := pduToUint32(discontTimes[idx])

		im := emit.InterfaceMetrics{
			Name:        labels.Name,
			Alias:       labels.Alias,
			Type:        labels.Type,
			Speed:       labels.Speed,
			MTU:         labels.MTU,
			OperStatus:  oper,
			AdminStatus: admin,
		}

		// Compute rates for each counter
		if row, ok := counters[idx]; ok {
			// Max rate: ifHighSpeed (Mbps) → bytes/sec × 1.1 headroom
			maxRate := float64(labels.Speed) * 1e6 / 8 * 1.1

			im.BytesRxRate = p.computeCounterRate(OIDIfHCInOctets, idx, row, pollTime, sysUpTime, discontTime, maxRate)
			im.BytesTxRate = p.computeCounterRate(OIDIfHCOutOctets, idx, row, pollTime, sysUpTime, discontTime, maxRate)
			im.PacketsRxRate = p.computeCounterRate(OIDIfHCInUcastPkts, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.PacketsTxRate = p.computeCounterRate(OIDIfHCOutUcastPkts, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.ErrorsRxRate = p.computeCounterRate(OIDIfInErrors, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.ErrorsTxRate = p.computeCounterRate(OIDIfOutErrors, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.DiscardsRxRate = p.computeCounterRate(OIDIfInDiscards, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.DiscardsTxRate = p.computeCounterRate(OIDIfOutDiscards, idx, row, pollTime, sysUpTime, discontTime, 0)
		}

		ifaceMetrics = append(ifaceMetrics, im)
	}

	// 8. Emit interface metrics
	if err := p.emitter.EmitInterfaceMetrics(ctx, p.deviceInfo, ifaceMetrics, pollTime); err != nil {
		p.logger.Error("emitting interface metrics", zap.Error(err))
	}

	// 9. Walk sensors from profile
	sensorMetrics, err := p.pollSensors(sysUpTime, pollTime)
	if err != nil {
		p.logger.Error("polling sensors", zap.Error(err))
	}

	// 10. Emit sensor metrics
	if len(sensorMetrics) > 0 {
		if err := p.emitter.EmitSensorMetrics(ctx, p.deviceInfo, sensorMetrics, pollTime); err != nil {
			p.logger.Error("emitting sensor metrics", zap.Error(err))
		}
	}

	// 11. Profile-driven metrics (Datadog profiles)
	var resolvedCount int
	if p.resolver != nil {
		resolved, err := p.resolver.Resolve(ctx, sysUpTime, pollTime)
		if err != nil {
			p.logger.Error("resolving profile metrics", zap.Error(err))
		} else {
			resolvedCount = len(resolved)
			p.emitResolved(ctx, resolved, pollTime)
		}
	}

	p.logger.Info("poll complete",
		zap.Int("interfaces", len(ifaceMetrics)),
		zap.Int("sensors", len(sensorMetrics)),
		zap.Int("resolved", resolvedCount),
		zap.Duration("duration", time.Since(pollTime)),
	)

	return nil
}

// emitResolved groups resolved metrics by data stream and emits them.
func (p *DevicePoller) emitResolved(ctx context.Context, metrics []ResolvedMetric, pollTime time.Time) {
	byStream := make(map[string][]emit.GenericMetric)
	for _, rm := range metrics {
		gm := emit.GenericMetric{
			Name:      rm.Name,
			Value:     rm.Value,
			RateValue: rm.RateValue,
			Type:      rm.Type,
			Tags:      rm.Tags,
			Index:     rm.Index,
		}
		byStream[rm.DataStream] = append(byStream[rm.DataStream], gm)
	}

	for stream, gms := range byStream {
		var err error
		if stream == "snmp.device" {
			err = p.emitter.EmitDeviceMetrics(ctx, p.deviceInfo, gms, pollTime)
		} else {
			err = p.emitter.EmitGenericMetrics(ctx, p.deviceInfo, stream, gms, pollTime)
		}
		if err != nil {
			p.logger.Error("emitting resolved metrics",
				zap.String("stream", stream),
				zap.Error(err))
		}
	}
}

func (p *DevicePoller) getSysUpTime() (uint32, error) {
	pkt, err := p.client.Get([]string{OIDSysUpTime})
	if err != nil {
		return 0, err
	}
	if len(pkt.Variables) == 0 {
		return 0, fmt.Errorf("empty response for sysUpTime")
	}
	return pduToUint32(pkt.Variables[0]), nil
}

func (p *DevicePoller) cacheLabels(indices map[string]bool) error {
	labelOIDs := []string{OIDIfName, OIDIfAlias, OIDIfType, OIDIfHighSpeed, OIDIfMtu}
	table, err := snmplib.WalkTable(p.client, labelOIDs)
	if err != nil {
		return err
	}

	p.ifLabels = make(map[string]*InterfaceLabels, len(indices))
	for idx := range indices {
		row := table[idx]
		if row == nil {
			continue
		}
		p.ifLabels[idx] = &InterfaceLabels{
			Name:  pduToString(row[OIDIfName]),
			Alias: pduToString(row[OIDIfAlias]),
			Type:  ifTypeToString(pduToInt64(row[OIDIfType])),
			Speed: pduToInt64(row[OIDIfHighSpeed]),
			MTU:   pduToInt64(row[OIDIfMtu]),
		}
	}

	return nil
}

func (p *DevicePoller) cacheDeviceInfo() {
	p.deviceInfo = emit.DeviceInfo{
		IP: p.client.Target(),
	}

	pkt, err := p.client.Get([]string{OIDSysName, OIDSysLocation, OIDSysObjectID})
	if err != nil {
		p.logger.Warn("could not GET system scalars", zap.Error(err))
		return
	}
	for _, v := range pkt.Variables {
		switch v.Name {
		case OIDSysName:
			p.deviceInfo.SysName = pduToString(v)
		case OIDSysLocation:
			p.deviceInfo.SysLocation = pduToString(v)
		}
	}

	if p.profile != nil {
		p.deviceInfo.ProfileName = p.profile.Name
	}
}

func (p *DevicePoller) filterInterfaces(indices map[string]bool, operStatus map[string]gosnmp.SnmpPDU) []string {
	nameRegexes, _ := p.config.InterfaceFilter.CompiledNameRegex()

	var result []string
	for idx := range indices {
		labels := p.ifLabels[idx]
		if labels == nil {
			continue
		}

		// Filter by ifType
		ifType := ifTypeToInt(labels.Type)
		excluded := false
		for _, excl := range p.config.InterfaceFilter.ExcludeTypes {
			if ifType == excl {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}

		// Filter by name regex
		for _, re := range nameRegexes {
			if re.MatchString(labels.Name) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}

		// Filter by oper status
		if p.config.InterfaceFilter.ExcludeOperDown {
			if pduToInt64(operStatus[idx]) != 1 {
				continue
			}
		}

		result = append(result, idx)
	}
	return result
}

func (p *DevicePoller) computeCounterRate(
	oid string, idx string,
	row map[string]gosnmp.SnmpPDU,
	pollTime time.Time, sysUpTime uint32, discontTime uint32,
	maxRate float64,
) *float64 {
	pdu, ok := row[oid]
	if !ok {
		return nil
	}

	val := pduToUint64(pdu)
	key := oid + "." + idx

	rate, valid := p.rates.ComputeRate(key, val, pollTime, sysUpTime, discontTime, maxRate)
	if !valid {
		return nil
	}
	return &rate
}

func (p *DevicePoller) pollSensors(sysUpTime uint32, pollTime time.Time) ([]emit.SensorMetric, error) {
	if p.profile == nil {
		return nil, nil
	}

	var metrics []emit.SensorMetric
	for _, sensor := range p.profile.Sensors {
		switch sensor.Type {
		case "scalar":
			pkt, err := p.client.Get([]string{sensor.OID})
			if err != nil {
				p.logger.Warn("sensor GET failed", zap.String("sensor", sensor.Name), zap.Error(err))
				continue
			}
			if len(pkt.Variables) > 0 {
				val := pduToFloat64(pkt.Variables[0])
				metrics = append(metrics, emit.SensorMetric{
					MetricName: sensor.Metric,
					Category:   sensor.Category,
					Value:      val,
				})
			}
		case "table":
			rows, err := p.client.WalkColumn(sensor.OID)
			if err != nil {
				p.logger.Warn("sensor walk failed", zap.String("sensor", sensor.Name), zap.Error(err))
				continue
			}
			for idx, pdu := range rows {
				val := pduToFloat64(pdu)
				metrics = append(metrics, emit.SensorMetric{
					MetricName: sensor.Metric,
					Category:   sensor.Category,
					Index:      idx,
					Value:      val,
				})
			}
		default:
			// Default to scalar
			pkt, err := p.client.Get([]string{sensor.OID})
			if err != nil {
				continue
			}
			if len(pkt.Variables) > 0 {
				metrics = append(metrics, emit.SensorMetric{
					MetricName: sensor.Metric,
					Category:   sensor.Category,
					Value:      pduToFloat64(pkt.Variables[0]),
				})
			}
		}
	}

	return metrics, nil
}

// PDU conversion helpers

func pduToString(pdu gosnmp.SnmpPDU) string {
	switch v := pdu.Value.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func pduToInt64(pdu gosnmp.SnmpPDU) int64 {
	switch v := pdu.Value.(type) {
	case int:
		return int64(v)
	case int64:
		return v
	case uint:
		return int64(v)
	case uint64:
		return int64(v)
	case uint32:
		return int64(v)
	default:
		return 0
	}
}

func pduToUint32(pdu gosnmp.SnmpPDU) uint32 {
	switch v := pdu.Value.(type) {
	case uint32:
		return v
	case int:
		return uint32(v)
	case uint:
		return uint32(v)
	case uint64:
		return uint32(v)
	default:
		return 0
	}
}

func pduToUint64(pdu gosnmp.SnmpPDU) uint64 {
	switch v := pdu.Value.(type) {
	case uint64:
		return v
	case uint:
		return uint64(v)
	case uint32:
		return uint64(v)
	case int:
		return uint64(v)
	case int64:
		return uint64(v)
	default:
		return 0
	}
}

func pduToFloat64(pdu gosnmp.SnmpPDU) float64 {
	switch v := pdu.Value.(type) {
	case float64:
		return v
	case float32:
		return float64(v)
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case uint:
		return float64(v)
	case uint64:
		return float64(v)
	case uint32:
		return float64(v)
	default:
		return 0
	}
}

// ifTypeToString converts an IANA ifType integer to a string name.
// Only covers common types for filtering purposes.
func ifTypeToString(ifType int64) string {
	switch ifType {
	case 1:
		return "other"
	case 6:
		return "ethernetCsmacd"
	case 24:
		return "softwareLoopback"
	case 53:
		return "propVirtual"
	case 131:
		return "tunnel"
	case 135:
		return "l2vlan"
	case 136:
		return "l3ipvlan"
	case 161:
		return "ieee8023adLag"
	default:
		return strconv.FormatInt(ifType, 10)
	}
}

// ifTypeToInt converts a type string back to int for filtering.
// Returns -1 if the string is a known name without a mapping.
func ifTypeToInt(typeStr string) int {
	n, err := strconv.Atoi(typeStr)
	if err == nil {
		return n
	}
	switch typeStr {
	case "other":
		return 1
	case "ethernetCsmacd":
		return 6
	case "softwareLoopback":
		return 24
	case "propVirtual":
		return 53
	case "tunnel":
		return 131
	case "l2vlan":
		return 135
	case "l3ipvlan":
		return 136
	case "ieee8023adLag":
		return 161
	default:
		return -1
	}
}
