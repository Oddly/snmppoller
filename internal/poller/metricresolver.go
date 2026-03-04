package poller

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/sam/snmppoller/internal/profile"
	snmplib "github.com/sam/snmppoller/internal/snmp"
)

// ResolvedMetric is a single collected data point with routing info.
type ResolvedMetric struct {
	Name       string            // Datadog metric name (e.g. "ifHCInOctets", "tcpCurrEstab")
	MIB        string            // Source MIB (e.g. "IF-MIB", "TCP-MIB")
	Type       string            // gauge, rate, monotonic_count, monotonic_count_and_rate
	Value      float64           // Gauge value or raw counter value
	RateValue  *float64          // Computed rate (for rate/monotonic_count_and_rate types)
	Tags       map[string]string // Resolved tags (interface, interface_alias, etc.)
	Index      string            // Row index for table metrics, empty for scalars
	DataStream string            // snmp.interface, snmp.device, snmp.sensor
}

// MetricResolver walks a Datadog profile's metrics and resolves them against an SNMP client.
type MetricResolver struct {
	client   SNMPClient
	ddprof   *profile.DDProfile
	rates    *snmplib.RateCalculator
	logger   *zap.Logger
	tagCache map[string]map[string]gosnmp.SnmpPDU // columnOID → (index → PDU), cached per-poll
}

// NewMetricResolver creates a resolver for the given profile.
// It reuses the provided RateCalculator for counter rate computation.
func NewMetricResolver(client SNMPClient, ddprof *profile.DDProfile, rates *snmplib.RateCalculator, logger *zap.Logger) *MetricResolver {
	return &MetricResolver{
		client: client,
		ddprof: ddprof,
		rates:  rates,
		logger: logger,
	}
}

// Resolve walks all metrics in the profile and returns resolved data points.
func (r *MetricResolver) Resolve(ctx context.Context, sysUpTime uint32, pollTime time.Time) ([]ResolvedMetric, error) {
	r.tagCache = make(map[string]map[string]gosnmp.SnmpPDU)
	defer func() { r.tagCache = nil }()

	var results []ResolvedMetric

	for i := range r.ddprof.Metrics {
		mc := &r.ddprof.Metrics[i]

		if mc.IsScalar() {
			resolved, err := r.resolveScalar(mc, sysUpTime, pollTime)
			if err != nil {
				r.logger.Warn("scalar resolve failed",
					zap.String("name", mc.Symbol.Name),
					zap.Error(err))
				continue
			}
			if resolved != nil {
				results = append(results, *resolved)
			}
		} else if mc.Table != nil {
			tableResults, err := r.resolveTable(mc, sysUpTime, pollTime)
			if err != nil {
				r.logger.Warn("table resolve failed",
					zap.String("table", mc.Table.Name),
					zap.Error(err))
				continue
			}
			results = append(results, tableResults...)
		}
	}

	return results, nil
}

func (r *MetricResolver) resolveScalar(mc *profile.DDMetricConfig, sysUpTime uint32, pollTime time.Time) (*ResolvedMetric, error) {
	oid := normalizeOIDDot(mc.Symbol.OID)
	pkt, err := r.client.Get([]string{oid})
	if err != nil {
		return nil, err
	}
	if len(pkt.Variables) == 0 || pkt.Variables[0].Type == gosnmp.NoSuchObject || pkt.Variables[0].Type == gosnmp.NoSuchInstance {
		return nil, nil
	}

	val := pduToFloat64(pkt.Variables[0])
	if mc.Symbol.ScaleFactor != 0 {
		val *= mc.Symbol.ScaleFactor
	}

	metricType := effectiveType(mc.MetricType)
	rm := &ResolvedMetric{
		Name:       mc.Symbol.Name,
		MIB:        mc.MIB,
		Type:       metricType,
		Value:      val,
		Tags:       make(map[string]string),
		DataStream: "snmp.device",
	}

	// For counter types, compute rate
	if isCounterType(metricType) {
		rate, valid := r.rates.ComputeRate(
			"dd."+oid, uint64(val), pollTime, sysUpTime, 0, 0)
		if valid {
			rm.RateValue = &rate
		}
	}

	return rm, nil
}

func (r *MetricResolver) resolveTable(mc *profile.DDMetricConfig, sysUpTime uint32, pollTime time.Time) ([]ResolvedMetric, error) {
	if len(mc.Symbols) == 0 {
		return nil, nil
	}

	// Walk all symbol columns
	symbolOIDs := make([]string, len(mc.Symbols))
	for i, sym := range mc.Symbols {
		symbolOIDs[i] = normalizeOIDDot(sym.OID)
	}

	table, err := snmplib.WalkTable(r.client, symbolOIDs)
	if err != nil {
		return nil, fmt.Errorf("walking table %s: %w", mc.Table.Name, err)
	}

	// Resolve tag columns (cached)
	tagColumns := r.resolveTagColumns(mc.MetricTags)

	// Determine data stream from tags
	dataStream := classifyDataStream(mc.MetricTags)

	metricType := effectiveType(mc.MetricType)
	var results []ResolvedMetric

	for idx, row := range table {
		tags := r.buildRowTags(mc.MetricTags, tagColumns, idx)

		for i, sym := range mc.Symbols {
			oid := symbolOIDs[i]
			pdu, ok := row[oid]
			if !ok {
				continue
			}

			val := pduToFloat64(pdu)
			if sym.ScaleFactor != 0 {
				val *= sym.ScaleFactor
			}

			rm := ResolvedMetric{
				Name:       sym.Name,
				MIB:        mc.MIB,
				Type:       metricType,
				Value:      val,
				Tags:       copyTags(tags),
				Index:      idx,
				DataStream: dataStream,
			}

			if isCounterType(metricType) {
				key := "dd." + oid + "." + idx
				rate, valid := r.rates.ComputeRate(
					key, uint64(val), pollTime, sysUpTime, 0, 0)
				if valid {
					rm.RateValue = &rate
				}
			}

			results = append(results, rm)
		}
	}

	return results, nil
}

// resolveTagColumns walks tag column OIDs (once per poll, cached).
func (r *MetricResolver) resolveTagColumns(tags []profile.DDMetricTag) map[string]map[string]gosnmp.SnmpPDU {
	cols := make(map[string]map[string]gosnmp.SnmpPDU)
	for _, tag := range tags {
		if tag.Symbol == nil {
			continue
		}
		oid := normalizeOIDDot(tag.Symbol.OID)
		if _, cached := r.tagCache[oid]; !cached {
			walked, err := r.client.WalkColumn(oid)
			if err != nil {
				r.logger.Warn("tag column walk failed",
					zap.String("oid", oid),
					zap.Error(err))
				r.tagCache[oid] = make(map[string]gosnmp.SnmpPDU)
			} else {
				r.tagCache[oid] = walked
			}
		}
		cols[oid] = r.tagCache[oid]
	}
	return cols
}

// buildRowTags resolves tag values for a specific row index.
func (r *MetricResolver) buildRowTags(tags []profile.DDMetricTag, tagColumns map[string]map[string]gosnmp.SnmpPDU, idx string) map[string]string {
	result := make(map[string]string)
	for _, tag := range tags {
		if tag.Tag == "" {
			continue
		}

		if tag.Symbol != nil {
			// Column-based tag
			oid := normalizeOIDDot(tag.Symbol.OID)
			if col, ok := tagColumns[oid]; ok {
				if pdu, found := col[idx]; found {
					val := pduToString(pdu)
					// Apply mapping if present
					if len(tag.Mapping) > 0 {
						if intVal, err := strconv.Atoi(val); err == nil {
							if mapped, ok := tag.Mapping[intVal]; ok {
								val = mapped
							}
						}
					}
					result[tag.Tag] = val
				}
			}
		} else if tag.Index > 0 {
			// Index-based tag: extract Nth component of the OID suffix
			parts := strings.Split(idx, ".")
			pos := tag.Index - 1 // 1-based → 0-based
			if pos >= 0 && pos < len(parts) {
				val := parts[pos]
				if len(tag.Mapping) > 0 {
					if intVal, err := strconv.Atoi(val); err == nil {
						if mapped, ok := tag.Mapping[intVal]; ok {
							val = mapped
						}
					}
				}
				result[tag.Tag] = val
			}
		}
	}
	return result
}

// classifyDataStream determines the data stream based on metric tags.
// If any tag has tag: "interface", this is an interface metric.
func classifyDataStream(tags []profile.DDMetricTag) string {
	for _, tag := range tags {
		if tag.Tag == "interface" {
			return "snmp.interface"
		}
	}
	return "snmp.sensor"
}

func effectiveType(metricType string) string {
	if metricType == "" {
		return "gauge"
	}
	return metricType
}

func isCounterType(metricType string) bool {
	switch metricType {
	case "rate", "monotonic_count", "monotonic_count_and_rate":
		return true
	}
	return false
}

func copyTags(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// normalizeOIDDot ensures the OID has a leading dot.
func normalizeOIDDot(oid string) string {
	if oid == "" || oid[0] == '.' {
		return oid
	}
	return "." + oid
}
