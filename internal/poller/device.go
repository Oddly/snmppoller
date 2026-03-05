package poller

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/oddly/snmppoller/internal/config"
	"github.com/oddly/snmppoller/internal/emit"
	"github.com/oddly/snmppoller/internal/metrics"
	"github.com/oddly/snmppoller/internal/profile"
	snmplib "github.com/oddly/snmppoller/internal/snmp"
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

	// 64-bit HC counters (preferred)
	OIDIfHCInOctets     = ".1.3.6.1.2.1.31.1.1.1.6"
	OIDIfHCOutOctets    = ".1.3.6.1.2.1.31.1.1.1.10"
	OIDIfHCInUcastPkts  = ".1.3.6.1.2.1.31.1.1.1.7"
	OIDIfHCOutUcastPkts = ".1.3.6.1.2.1.31.1.1.1.11"

	// 32-bit fallback counters
	OIDIfInOctets      = ".1.3.6.1.2.1.2.2.1.10"
	OIDIfOutOctets     = ".1.3.6.1.2.1.2.2.1.16"
	OIDIfInUcastPkts   = ".1.3.6.1.2.1.2.2.1.11"
	OIDIfOutUcastPkts  = ".1.3.6.1.2.1.2.2.1.17"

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

	// StaggerDelay is an optional delay before the first poll to spread
	// device polls across the collection interval.
	StaggerDelay time.Duration

	// Availability tracking
	consecutiveFailures int
	deviceState         string // "reachable" or "unreachable"
	lastProbeTime       time.Time

	// HC counter support: true = use 64-bit HC counters, false = 32-bit fallback.
	// Detected on first legacy poll and cached for the device lifetime.
	useHC    bool
	hcProbed bool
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

	// Use DD profile filename (sans .yaml) as the canonical profile name.
	name := ddprof.Filename
	if strings.HasSuffix(name, ".yaml") {
		name = strings.TrimSuffix(name, ".yaml")
	} else if strings.HasSuffix(name, ".yml") {
		name = strings.TrimSuffix(name, ".yml")
	}
	p.deviceInfo.ProfileName = name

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
	// Apply stagger delay before the first poll to spread device polls.
	if p.StaggerDelay > 0 {
		p.logger.Info("staggering first poll", zap.Duration("delay", p.StaggerDelay))
		select {
		case <-ctx.Done():
			return
		case <-time.After(p.StaggerDelay):
		}
	}

	ticker := time.NewTicker(p.config.CollectionInterval)
	defer ticker.Stop()

	// Poll immediately on start (after stagger)
	p.doPoll(ctx, time.Now())

	for {
		select {
		case <-ctx.Done():
			p.logger.Info("stopping device poller")
			return
		case <-ticker.C:
			p.doPoll(ctx, time.Now())
		}
	}
}

// doPoll wraps Poll with device availability tracking and Prometheus instrumentation.
func (p *DevicePoller) doPoll(ctx context.Context, now time.Time) {
	avail := p.config.SNMP.Availability
	target := p.client.Target()

	if p.deviceState == "unreachable" {
		// Only probe at the unreachable interval.
		if now.Sub(p.lastProbeTime) < avail.UnreachableInterval {
			return
		}
		p.lastProbeTime = now

		// Lightweight probe: GET sysUpTime
		_, err := p.getSysUpTime()
		if err != nil {
			p.logger.Debug("unreachable device probe failed", zap.Error(err))
			return
		}

		// Device is back
		p.deviceState = "reachable"
		p.consecutiveFailures = 0
		p.logger.Info("device reachable again")
		metrics.Devices.WithLabelValues("unreachable").Dec()
		metrics.Devices.WithLabelValues("reachable").Inc()
	}

	start := time.Now()
	if err := p.Poll(ctx, now); err != nil {
		p.logger.Error("poll failed", zap.Error(err))
		metrics.PollErrors.WithLabelValues(target).Inc()
		p.consecutiveFailures++
		if avail.UnreachableThreshold > 0 && p.consecutiveFailures >= avail.UnreachableThreshold {
			p.deviceState = "unreachable"
			p.lastProbeTime = now
			p.logger.Warn("device marked unreachable",
				zap.Int("consecutive_failures", p.consecutiveFailures))
			metrics.Devices.WithLabelValues("reachable").Dec()
			metrics.Devices.WithLabelValues("unreachable").Inc()
		}
		return
	}

	elapsed := time.Since(start).Seconds()
	profileName := p.deviceInfo.ProfileName
	if profileName == "" {
		profileName = "unknown"
	}
	metrics.PollDuration.WithLabelValues(target, profileName).Observe(elapsed)
	p.consecutiveFailures = 0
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

	// Cache device info on first poll
	if p.deviceInfo.IP == "" {
		p.cacheDeviceInfo()
	}

	var ifaceCount, sensorCount, resolvedCount int

	if p.resolver != nil {
		// Profile-driven path: resolver walks all metrics from the DD profile.
		// Interface metrics are converted to InterfaceMetrics for backward compat.
		resolved, err := p.resolver.Resolve(ctx, sysUpTime, pollTime)
		if err != nil {
			p.logger.Error("resolving profile metrics", zap.Error(err))
		} else {
			resolvedCount = len(resolved)
			ifaceCount = p.emitResolvedWithInterfaces(ctx, resolved, pollTime)
		}
	} else {
		// Legacy hardcoded path
		ifaceCount, err = p.pollLegacyInterfaces(ctx, sysUpTime, pollTime)
		if err != nil {
			p.logger.Error("legacy interface poll", zap.Error(err))
		}
	}

	// Walk sensors from legacy profile (only when DD resolver is not active,
	// since the resolver already handles all metrics from the DD profile).
	if p.resolver == nil {
		sensorMetrics, err := p.pollSensors(sysUpTime, pollTime)
		if err != nil {
			p.logger.Error("polling sensors", zap.Error(err))
		}
		sensorCount = len(sensorMetrics)

		if sensorCount > 0 {
			if err := p.emitter.EmitSensorMetrics(ctx, p.deviceInfo, sensorMetrics, pollTime); err != nil {
				p.logger.Error("emitting sensor metrics", zap.Error(err))
			}
		}
	}

	p.logger.Info("poll complete",
		zap.Int("interfaces", ifaceCount),
		zap.Int("sensors", sensorCount),
		zap.Int("resolved", resolvedCount),
		zap.Duration("duration", time.Since(pollTime)),
	)

	return nil
}

// pollLegacyInterfaces implements the original hardcoded interface polling path.
func (p *DevicePoller) pollLegacyInterfaces(ctx context.Context, sysUpTime uint32, pollTime time.Time) (int, error) {
	operStatus, err := p.client.WalkColumn(OIDIfOperStatus)
	if err != nil {
		return 0, fmt.Errorf("walking ifOperStatus: %w", err)
	}
	adminStatus, err := p.client.WalkColumn(OIDIfAdminStatus)
	if err != nil {
		return 0, fmt.Errorf("walking ifAdminStatus: %w", err)
	}

	indices := make(map[string]bool)
	for idx := range operStatus {
		indices[idx] = true
	}

	if p.ifLabels == nil {
		if err := p.cacheLabels(indices); err != nil {
			return 0, fmt.Errorf("caching interface labels: %w", err)
		}
	}

	filtered := p.filterInterfaces(indices, operStatus)

	// Detect HC counter support on first poll.
	if !p.hcProbed {
		p.hcProbed = true
		p.useHC = true
		probe, probeErr := p.client.WalkColumn(OIDIfHCInOctets)
		if probeErr != nil || len(probe) == 0 {
			p.useHC = false
			p.logger.Info("device does not support 64-bit HC counters, using 32-bit fallback")
		}
	}

	var counterOIDs []string
	if p.useHC {
		counterOIDs = []string{
			OIDIfHCInOctets, OIDIfHCOutOctets,
			OIDIfHCInUcastPkts, OIDIfHCOutUcastPkts,
			OIDIfInErrors, OIDIfOutErrors,
			OIDIfInDiscards, OIDIfOutDiscards,
		}
	} else {
		counterOIDs = []string{
			OIDIfInOctets, OIDIfOutOctets,
			OIDIfInUcastPkts, OIDIfOutUcastPkts,
			OIDIfInErrors, OIDIfOutErrors,
			OIDIfInDiscards, OIDIfOutDiscards,
		}
	}
	counters, err := snmplib.WalkTable(p.client, counterOIDs)
	if err != nil {
		return 0, fmt.Errorf("walking counter columns: %w", err)
	}

	discontTimes, err := p.client.WalkColumn(OIDIfCounterDiscontinuityTime)
	if err != nil {
		p.logger.Warn("could not walk ifCounterDiscontinuityTime, ignoring", zap.Error(err))
		discontTimes = make(map[string]gosnmp.SnmpPDU)
	}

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

		if row, ok := counters[idx]; ok {
			maxRate := float64(labels.Speed) * 1e6 / 8 * 1.1

			var oidRx, oidTx, oidPktsRx, oidPktsTx string
			if p.useHC {
				oidRx, oidTx = OIDIfHCInOctets, OIDIfHCOutOctets
				oidPktsRx, oidPktsTx = OIDIfHCInUcastPkts, OIDIfHCOutUcastPkts
			} else {
				oidRx, oidTx = OIDIfInOctets, OIDIfOutOctets
				oidPktsRx, oidPktsTx = OIDIfInUcastPkts, OIDIfOutUcastPkts
			}

			im.BytesRxRate = p.computeCounterRate(oidRx, idx, row, pollTime, sysUpTime, discontTime, maxRate)
			im.BytesTxRate = p.computeCounterRate(oidTx, idx, row, pollTime, sysUpTime, discontTime, maxRate)
			im.PacketsRxRate = p.computeCounterRate(oidPktsRx, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.PacketsTxRate = p.computeCounterRate(oidPktsTx, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.ErrorsRxRate = p.computeCounterRate(OIDIfInErrors, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.ErrorsTxRate = p.computeCounterRate(OIDIfOutErrors, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.DiscardsRxRate = p.computeCounterRate(OIDIfInDiscards, idx, row, pollTime, sysUpTime, discontTime, 0)
			im.DiscardsTxRate = p.computeCounterRate(OIDIfOutDiscards, idx, row, pollTime, sysUpTime, discontTime, 0)
		}

		ifaceMetrics = append(ifaceMetrics, im)
	}

	if err := p.emitter.EmitInterfaceMetrics(ctx, p.deviceInfo, ifaceMetrics, pollTime); err != nil {
		p.logger.Error("emitting interface metrics", zap.Error(err))
	}

	return len(ifaceMetrics), nil
}

// ifMIBRateMapping maps Datadog IF-MIB metric names to InterfaceMetrics rate fields.
// Only metrics with a rate value are mapped here.
var ifMIBRateMapping = map[string]string{
	"ifHCInOctets":    "BytesRxRate",
	"ifHCOutOctets":   "BytesTxRate",
	"ifHCInUcastPkts": "PacketsRxRate",
	"ifHCOutUcastPkts": "PacketsTxRate",
	"ifInErrors":      "ErrorsRxRate",
	"ifOutErrors":     "ErrorsTxRate",
	"ifInDiscards":    "DiscardsRxRate",
	"ifOutDiscards":   "DiscardsTxRate",
}

// resolvedIfRow groups resolved metrics for a single interface index.
type resolvedIfRow struct {
	name        string
	alias       string
	operStatus  float64
	adminStatus float64
	speed       float64
	rates       map[string]*float64 // field name → rate value
}

// emitResolvedWithInterfaces splits resolved metrics: snmp.interface metrics are
// converted to InterfaceMetrics for backward-compat emission, everything else goes
// through the generic emit path. Returns the number of interfaces emitted.
func (p *DevicePoller) emitResolvedWithInterfaces(ctx context.Context, metrics []ResolvedMetric, pollTime time.Time) int {
	// Partition metrics by data stream
	ifaceRows := make(map[string]*resolvedIfRow) // index → row
	var deviceMetrics []emit.GenericMetric
	var otherByStream = make(map[string][]emit.GenericMetric)

	for _, rm := range metrics {
		if rm.DataStream == "snmp.interface" {
			row := ifaceRows[rm.Index]
			if row == nil {
				row = &resolvedIfRow{
					name:  rm.Tags["interface"],
					alias: rm.Tags["interface_alias"],
					rates: make(map[string]*float64),
				}
				ifaceRows[rm.Index] = row
			}

			// Map known IF-MIB metrics
			switch rm.Name {
			case "ifOperStatus":
				row.operStatus = rm.Value
			case "ifAdminStatus":
				row.adminStatus = rm.Value
			case "ifHighSpeed":
				row.speed = rm.Value
			default:
				if field, ok := ifMIBRateMapping[rm.Name]; ok {
					row.rates[field] = rm.RateValue
				}
			}
		} else if rm.DataStream == "snmp.device" {
			gm := toGenericMetric(rm)
			gm.MIB = "" // device scalars don't need MIB — one doc per device
			deviceMetrics = append(deviceMetrics, gm)
		} else {
			otherByStream[rm.DataStream] = append(otherByStream[rm.DataStream], toGenericMetric(rm))
		}
	}

	// Convert interface rows to InterfaceMetrics, applying filters
	var ifaceMetrics []emit.InterfaceMetrics
	for _, row := range ifaceRows {
		if row.name == "" {
			continue
		}

		// Apply interface filtering
		if p.shouldFilterInterface(row) {
			continue
		}

		im := emit.InterfaceMetrics{
			Name:           row.name,
			Alias:          row.alias,
			Speed:          int64(row.speed),
			OperStatus:     int64(row.operStatus),
			AdminStatus:    int64(row.adminStatus),
			BytesRxRate:    row.rates["BytesRxRate"],
			BytesTxRate:    row.rates["BytesTxRate"],
			PacketsRxRate:  row.rates["PacketsRxRate"],
			PacketsTxRate:  row.rates["PacketsTxRate"],
			ErrorsRxRate:   row.rates["ErrorsRxRate"],
			ErrorsTxRate:   row.rates["ErrorsTxRate"],
			DiscardsRxRate: row.rates["DiscardsRxRate"],
			DiscardsTxRate: row.rates["DiscardsTxRate"],
		}
		ifaceMetrics = append(ifaceMetrics, im)
	}

	// Emit interface metrics via the backward-compat path
	if err := p.emitter.EmitInterfaceMetrics(ctx, p.deviceInfo, ifaceMetrics, pollTime); err != nil {
		p.logger.Error("emitting interface metrics", zap.Error(err))
	}

	// Emit device-level metrics
	if len(deviceMetrics) > 0 {
		if err := p.emitter.EmitDeviceMetrics(ctx, p.deviceInfo, deviceMetrics, pollTime); err != nil {
			p.logger.Error("emitting device metrics", zap.Error(err))
		}
	}

	// Emit other data streams (snmp.sensor, etc.) with row grouping.
	// Metrics from the same (MIB, Index) are merged into a single row so the
	// OTLP→ES exporter consolidates them into one document.
	for stream, gms := range otherByStream {
		merged := mergeByRow(gms)
		if err := p.emitter.EmitGenericMetrics(ctx, p.deviceInfo, stream, merged, pollTime); err != nil {
			p.logger.Error("emitting resolved metrics",
				zap.String("stream", stream),
				zap.Error(err))
		}
	}

	return len(ifaceMetrics)
}

// shouldFilterInterface applies interface filter rules to a resolved interface row.
func (p *DevicePoller) shouldFilterInterface(row *resolvedIfRow) bool {
	// Filter by oper status
	if p.config.InterfaceFilter.ExcludeOperDown && int64(row.operStatus) != 1 {
		return true
	}

	// Filter by name regex
	nameRegexes, _ := p.config.InterfaceFilter.CompiledNameRegex()
	for _, re := range nameRegexes {
		if re.MatchString(row.name) {
			return true
		}
	}

	return false
}

func toGenericMetric(rm ResolvedMetric) emit.GenericMetric {
	return emit.GenericMetric{
		Name:      rm.Name,
		Value:     rm.Value,
		RateValue: rm.RateValue,
		Type:      rm.Type,
		Tags:      rm.Tags,
		Index:     rm.Index,
		MIB:       rm.MIB,
		Table:     rm.Table,
	}
}

// rowKey identifies a unique table row by MIB, table OID, and index.
// Two DDMetricConfig entries walking different tables (e.g. ospfIfTable vs
// ospfNbrTable) within the same MIB must not be merged.
type rowKey struct{ MIB, Table, Index string }

// mergeByRow groups metrics by (MIB, Table, Index), merges their tags (last
// wins), and returns a sorted flat slice where same-row metrics are contiguous.
func mergeByRow(metrics []emit.GenericMetric) []emit.GenericMetric {
	type mergedRow struct {
		tags    map[string]string
		indices []int // positions in the original slice
	}

	groups := map[rowKey]*mergedRow{}
	var order []rowKey // preserve first-seen order

	for i, gm := range metrics {
		key := rowKey{gm.MIB, gm.Table, gm.Index}
		row := groups[key]
		if row == nil {
			row = &mergedRow{tags: map[string]string{}}
			groups[key] = row
			order = append(order, key)
		}
		maps.Copy(row.tags, gm.Tags)
		row.indices = append(row.indices, i)
	}

	// Sort by (MIB, Table, Index) so same-row metrics are contiguous.
	sort.Slice(order, func(i, j int) bool {
		if order[i].MIB != order[j].MIB {
			return order[i].MIB < order[j].MIB
		}
		if order[i].Table != order[j].Table {
			return order[i].Table < order[j].Table
		}
		return order[i].Index < order[j].Index
	})

	out := make([]emit.GenericMetric, 0, len(metrics))
	for _, key := range order {
		row := groups[key]
		for _, idx := range row.indices {
			gm := metrics[idx]
			gm.Tags = row.tags // all metrics in the group share the merged tag set
			out = append(out, gm)
		}
	}
	return out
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
	savedProfileName := p.deviceInfo.ProfileName
	p.deviceInfo = emit.DeviceInfo{
		IP:          p.client.Target(),
		ProfileName: savedProfileName,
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

	if p.resolver == nil && p.profile != nil {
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

	// HC counters are 64-bit Counter64; everything else (including 32-bit octet/packet
	// fallbacks and error/discard counters) is 32-bit Counter32.
	width := snmplib.Counter32
	if p.useHC {
		switch oid {
		case OIDIfHCInOctets, OIDIfHCOutOctets, OIDIfHCInUcastPkts, OIDIfHCOutUcastPkts:
			width = snmplib.Counter64
		}
	}

	rate, valid := p.rates.ComputeRateWith(key, val, pollTime, sysUpTime, discontTime, maxRate, width)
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
