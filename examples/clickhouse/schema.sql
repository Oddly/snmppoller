-- ClickHouse schema for snmppoller metrics.
-- These tables use ReplacingMergeTree so late-arriving duplicates are collapsed.
-- TTL set to 90 days; adjust as needed.

CREATE DATABASE IF NOT EXISTS snmp;

CREATE TABLE IF NOT EXISTS snmp.device
(
    timestamp DateTime64(3),
    device_ip String,
    device_name String,
    device_vendor String,
    device_type String,
    device_profile String,
    device_location String,
    metric_name String,
    metric_value Float64
)
ENGINE = ReplacingMergeTree(timestamp)
ORDER BY (device_ip, metric_name, timestamp)
TTL toDateTime(timestamp) + INTERVAL 90 DAY;

CREATE TABLE IF NOT EXISTS snmp.interface
(
    timestamp DateTime64(3),
    device_ip String,
    device_name String,
    interface_name String,
    interface_alias String,
    interface_type String,
    interface_speed Int64,
    oper_status Int64,
    admin_status Int64,
    bytes_rx_rate Float64,
    bytes_tx_rate Float64,
    packets_rx_rate Float64,
    packets_tx_rate Float64,
    errors_rx_rate Float64,
    errors_tx_rate Float64,
    discards_rx_rate Float64,
    discards_tx_rate Float64
)
ENGINE = ReplacingMergeTree(timestamp)
ORDER BY (device_ip, interface_name, timestamp)
TTL toDateTime(timestamp) + INTERVAL 90 DAY;

CREATE TABLE IF NOT EXISTS snmp.sensor
(
    timestamp DateTime64(3),
    device_ip String,
    device_name String,
    metric_name String,
    category String,
    sensor_index String,
    metric_value Float64
)
ENGINE = ReplacingMergeTree(timestamp)
ORDER BY (device_ip, metric_name, sensor_index, timestamp)
TTL toDateTime(timestamp) + INTERVAL 90 DAY;
