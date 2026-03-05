# snmppoller — TODO

## Phase 2: Discovery + Robustness
- [x] Subnet scanner — concurrent scan of CIDR ranges, GET sysObjectID per IP
- [x] Device availability state machine (Reachable → Unreachable → Down)
  - Lightweight probe (GET sysUpTime.0) with 3s timeout
  - unreachable_threshold (default 3) before Down
  - unreachable_interval (default 5m) for Down probing
  - Internal metrics: snmp.poller.devices.{reachable,unreachable,down}
- [ ] Skip counters for down interfaces (skip_counters_for_down)
  - Walk ifOperStatus first, only walk counter columns for up interfaces
  - suppress_first_value on down→up transition
- [x] Polling stagger — distribute start times across collection_interval
- [x] SNMPv3 support (USM auth/priv, all protocols)
- [ ] SNMPv3 engineID discovery (Report PDU handshake)
  - (engineID, engineBoots, engineTime) caching per device
  - usmStatsNotInTimeWindows re-sync
  - Duplicate engineID detection
- [ ] SNMPv1 GETNEXT fallback when GETBULK fails
- [x] 64-bit HC counter detection with 32-bit fallback
  - Probe ifHCInOctets on first poll, cache fallback decision
- [x] Counter wrap correction (32-bit and 64-bit)
  - Detects wrap vs counter reset, uses maxRate sanity clamp
- [ ] ENTITY-MIB walk at discovery for resource attributes (serial, hardware, firmware)
  - Emit as snmp.inventory data stream
- [x] sysUpTime 497-day wrap detection
- [x] Per-device poll duration histogram metric (Prometheus)
- [x] OTLP send retry with exponential backoff
- [x] Prometheus self-metrics (/metrics, /healthz)
- [x] Dynamic re-discovery at configurable interval
- [x] SIGHUP config hot-reload
- [x] TLS client cert support for OTLP
- [x] GitHub Actions CI

## Phase 3: Profile Library + Data Quality
- [ ] Cross-table tag joins (DDMetricTag.Table references)
  - Pull tags from a different table with a different index space
  - Needed for: entPhysicalIndex mapping, Cisco cpeExtPsePortTable
- [ ] Enum-to-string conversion via mapping dictionaries
  - DDMetricTag.Mapping already partially works, extend to profile-level enums
  - Consider Prometheus-style EnumAsStateSet for state metrics
- [ ] Metric transformation pipeline
  - extract_value regex (Datadog-style)
  - Computed/derived metrics (utilization % from counters + speed)
  - Chain transformations: scale → regex → map
- [ ] LibreNMS profile converter script (Python)
- [ ] Convert top ~50 vendors from LibreNMS os_discovery YAML
- [ ] Evaluate Kentik snmp-profiles as additional source
- [ ] Study Netdata SNMP 2024 profile format for ideas (regex sysOID, inheritance, computed metrics)
- [ ] Profile inheritance (cisco-ios-xe extends cisco-ios)
- [ ] Category vocabulary validation in CI
- [ ] Profile contribution guide
- [ ] Zabbix template importer

## Phase 4: ES + ClickHouse Integration + Dashboards
- [ ] Verified end-to-end ES pipeline (OTel Collector → ES with TSDS templates)
- [ ] Verified end-to-end ClickHouse pipeline (OTel Collector → ClickHouse)
- [ ] Grafana dashboards: device overview, interface traffic top-N, sensor health grid
  - Dashboard variants for ES and ClickHouse datasources
- [ ] Downsampling validation — ingest test data, trigger downsampling, verify field completeness
- [ ] Unmapped field audit (unmapped fields silently lost during downsampling — ES #94346)
- [ ] Kibana dashboard templates
- [ ] ES|QL example queries
- [ ] Full docker-compose stack: snmppoller + OTel Collector + ES + Kibana + Grafana

## Phase 5: Extensions
- [ ] SNMP trap receiver
  - Integrated trap → log/metric pipeline
  - MIB-based trap resolution
  - Correlation with polled device data
- [ ] ENTITY-MIB inventory collection (serial, hardware, firmware, chassis hierarchy)
- [ ] gNMI/NETCONF bridge
- [ ] HA target allocator with automatic rebalancing
- [ ] Counter state export for zero-gap failover (Redis/etcd)
- [ ] Wrap SNMP engine as native OTel Collector receiver (optional single-binary deployment)
- [ ] Multi-context devices (Cisco VRF — SNMP context per VRF)
- [ ] GoSNMPServer embedded in Go tests (needs fork to update gosnmp dependency)
- [ ] Profile replay tests with snmpsim + LibreNMS device walk library
- [ ] Monitor ECS mapping mode longevity in OTel ES exporter
- [ ] LLDP/CDP neighbor discovery for topology mapping
