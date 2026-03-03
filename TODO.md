# snmppoller — TODO

## Phase 2: Discovery + Robustness
- [ ] Subnet scanner — concurrent scan of CIDR ranges, GET sysObjectID per IP
- [ ] Device availability state machine (Reachable → Unreachable → Down)
  - Lightweight probe (GET sysUpTime.0) with 3s timeout
  - unreachable_threshold (default 3) before Down
  - unreachable_interval (default 5m) for Down probing
  - Internal metrics: snmp.poller.devices.{reachable,unreachable,down}
- [ ] Skip counters for down interfaces (skip_counters_for_down)
  - Walk ifOperStatus first, only walk counter columns for up interfaces
  - suppress_first_value on down→up transition
- [ ] Polling stagger — distribute start times across collection_interval
- [ ] SNMPv3 support
  - engineID discovery (Report PDU handshake)
  - (engineID, engineBoots, engineTime) caching per device
  - usmStatsNotInTimeWindows re-sync
  - Duplicate engineID detection
- [ ] SNMPv1 GETNEXT fallback when GETBULK fails
- [ ] 64-bit counter detection with 32-bit fallback
  - Try HC OID first, cache fallback decision
  - ifSpeed/ifHighSpeed reliability check: suppress byte/packet rates when speed > 100 Mbps and no HC counters
- [ ] ENTITY-MIB walk at discovery for resource attributes (serial, hardware, firmware)
- [ ] sysUpTime 497-day wrap detection + snmpEngineTime cross-check (v3)
- [ ] Per-device poll duration histogram metric
- [ ] OTLP send retry/backpressure (currently: log + drop)

## Phase 3: Profile Library
- [ ] LibreNMS profile converter script (Python)
- [ ] Convert top ~50 vendors from LibreNMS os_discovery YAML
- [ ] Evaluate Kentik snmp-profiles and DataDog NDM profiles as additional sources
- [ ] Study Netdata SNMP 2024 profile format for ideas (regex sysOID, inheritance, computed metrics)
- [ ] Profile inheritance (cisco-ios-xe extends cisco-ios)
- [ ] Computed metrics (e.g., memory utilization = memAvailReal / memTotalReal)
- [ ] Category vocabulary validation in CI
- [ ] Profile contribution guide
- [ ] Zabbix template importer

## Phase 4: ES Integration + Dashboards
- [ ] Downsampling validation — ingest test data, trigger downsampling, verify field completeness
- [ ] Unmapped field audit (unmapped fields silently lost during downsampling — ES #94346)
- [ ] Kibana dashboard templates: device overview, interface traffic top-N, sensor health grid
- [ ] ES|QL example queries
- [ ] Full docker-compose stack: snmppoller + OTel Collector + ES + Kibana

## Phase 5: Extensions
- [ ] SNMP trap receiver
- [ ] gNMI/NETCONF bridge
- [ ] HA target allocator with automatic rebalancing
- [ ] Counter state export for zero-gap failover (Redis/etcd)
- [ ] Wrap SNMP engine as native OTel Collector receiver (optional single-binary deployment)
- [ ] Multi-context devices (Cisco VRF — SNMP context per VRF)
- [ ] GoSNMPServer embedded in Go tests (needs fork to update gosnmp dependency)
- [ ] Profile replay tests with snmpsim + LibreNMS device walk library
- [ ] Monitor ECS mapping mode longevity in OTel ES exporter
