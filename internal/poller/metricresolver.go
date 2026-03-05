package poller

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/oddly/snmppoller/internal/profile"
	snmplib "github.com/oddly/snmppoller/internal/snmp"
)

// ResolvedMetric is a single collected data point with routing info.
type ResolvedMetric struct {
	Name       string            // Datadog metric name (e.g. "ifHCInOctets", "tcpCurrEstab")
	MIB        string            // Source MIB (e.g. "IF-MIB", "TCP-MIB")
	Table      string            // Source table OID (e.g. "1.3.6.1.2.1.14.10") — empty for scalars
	Type       string            // gauge, rate, monotonic_count, monotonic_count_and_rate
	Value      float64           // Gauge value or raw counter value
	RateValue  *float64          // Computed rate (for rate/monotonic_count_and_rate types)
	Tags       map[string]string // Resolved tags (interface, interface_alias, etc.)
	Index      string            // Row index for table metrics, empty for scalars
	DataStream string            // snmp.interface, snmp.device, snmp.sensor
}

// tagCacheEntry holds a cached tag column walk result with an expiry time.
type tagCacheEntry struct {
	data    map[string]gosnmp.SnmpPDU
	expires time.Time
}

// MetricResolver walks a Datadog profile's metrics and resolves them against an SNMP client.
type MetricResolver struct {
	client      SNMPClient
	ddprof      *profile.DDProfile
	rates       *snmplib.RateCalculator
	logger      *zap.Logger
	tagCacheTTL time.Duration
	tagCache    map[string]*tagCacheEntry // columnOID → cached walk, persists across polls
}

// NewMetricResolver creates a resolver for the given profile.
// It reuses the provided RateCalculator for counter rate computation.
func NewMetricResolver(client SNMPClient, ddprof *profile.DDProfile, rates *snmplib.RateCalculator, logger *zap.Logger) *MetricResolver {
	return &MetricResolver{
		client:      client,
		ddprof:      ddprof,
		rates:       rates,
		logger:      logger,
		tagCacheTTL: 5 * time.Minute,
		tagCache:    make(map[string]*tagCacheEntry),
	}
}

// Resolve walks all metrics in the profile and returns resolved data points.
func (r *MetricResolver) Resolve(ctx context.Context, sysUpTime uint32, pollTime time.Time) ([]ResolvedMetric, error) {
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

	// Collect walkable symbol OIDs — skip constant_value_one symbols (no OID to walk).
	var symbolOIDs []string
	for _, sym := range mc.Symbols {
		if sym.OID != "" {
			symbolOIDs = append(symbolOIDs, normalizeOIDDot(sym.OID))
		}
	}
	if len(symbolOIDs) == 0 {
		// All symbols are constant_value_one with no real OIDs — skip entirely.
		return nil, nil
	}

	table, err := snmplib.WalkTable(r.client, symbolOIDs)
	if err != nil {
		return nil, fmt.Errorf("walking table %s: %w", mc.Table.Name, err)
	}

	// Resolve tag columns (cached with TTL)
	tagColumns := r.resolveTagColumns(mc.MetricTags, pollTime)

	// Determine data stream from tags
	dataStream := classifyDataStream(mc.MetricTags)

	metricType := effectiveType(mc.MetricType)
	var results []ResolvedMetric

	// Build a list of walkable symbols (those with OIDs).
	type walkSym struct {
		sym profile.DDSymbol
		oid string
	}
	var walkSyms []walkSym
	for _, sym := range mc.Symbols {
		if sym.OID != "" {
			walkSyms = append(walkSyms, walkSym{sym, normalizeOIDDot(sym.OID)})
		}
	}

	for idx, row := range table {
		tags := r.buildRowTags(mc.MetricTags, tagColumns, idx)

		for _, ws := range walkSyms {
			pdu, ok := row[ws.oid]
			if !ok {
				continue
			}

			val := pduToFloat64(pdu)
			if ws.sym.ScaleFactor != 0 {
				val *= ws.sym.ScaleFactor
			}

			rm := ResolvedMetric{
				Name:       ws.sym.Name,
				MIB:        mc.MIB,
				Table:      normalizeOIDDot(mc.Table.OID),
				Type:       metricType,
				Value:      val,
				Tags:       copyTags(tags),
				Index:      idx,
				DataStream: dataStream,
			}

			if isCounterType(metricType) {
				key := "dd." + ws.oid + "." + idx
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

// resolveTagColumns walks tag column OIDs, using a persistent cache with TTL.
// Tag columns (interface names, aliases, types) rarely change, so we avoid
// re-walking them every poll cycle.
func (r *MetricResolver) resolveTagColumns(tags []profile.DDMetricTag, now time.Time) map[string]map[string]gosnmp.SnmpPDU {
	cols := make(map[string]map[string]gosnmp.SnmpPDU)
	for _, tag := range tags {
		if tag.Symbol == nil {
			continue
		}
		oid := normalizeOIDDot(tag.Symbol.OID)
		entry := r.tagCache[oid]
		if entry == nil || now.After(entry.expires) {
			walked, err := r.client.WalkColumn(oid)
			if err != nil {
				r.logger.Warn("tag column walk failed",
					zap.String("oid", oid),
					zap.Error(err))
				walked = make(map[string]gosnmp.SnmpPDU)
			}
			entry = &tagCacheEntry{data: walked, expires: now.Add(r.tagCacheTTL)}
			r.tagCache[oid] = entry
		}
		cols[oid] = entry.data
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
					var val string
					if tag.Symbol.Format != "" {
						val = formatPDUValue(pdu, tag.Symbol.Format)
					} else {
						val = pduToString(pdu)
					}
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
				// Skip tags whose resolved value is identical to the row
				// index — that information is already in the index dimension.
				if val == idx {
					continue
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

// formatPDUValue formats a PDU value according to a Datadog profile format hint.
func formatPDUValue(pdu gosnmp.SnmpPDU, format string) string {
	switch format {
	case "mac_address":
		if b, ok := pdu.Value.([]byte); ok && len(b) == 6 {
			return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
		}
	case "ip_address":
		if b, ok := pdu.Value.([]byte); ok && (len(b) == 4 || len(b) == 16) {
			return net.IP(b).String()
		}
	}
	return pduToString(pdu)
}

// normalizeOIDDot ensures the OID has a leading dot.
func normalizeOIDDot(oid string) string {
	if oid == "" || oid[0] == '.' {
		return oid
	}
	return "." + oid
}
