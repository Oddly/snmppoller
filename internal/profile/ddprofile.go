package profile

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// DDProfile represents a Datadog SNMP profile YAML file.
type DDProfile struct {
	// Filename is the base name of the YAML file (used for extends resolution).
	Filename string `yaml:"-"`

	SysObjectID SysObjectID      `yaml:"sysobjectid"`
	Extends     []string         `yaml:"extends"`
	Metrics     []DDMetricConfig `yaml:"metrics"`
	MetricTags  []DDGlobalTag    `yaml:"metric_tags"`
	Metadata    DDMetadata       `yaml:"metadata"`
	Device      DDDeviceInfo     `yaml:"device"`
}

// SysObjectID handles Datadog's flexible format: either a single string or a list.
type SysObjectID []string

func (s *SysObjectID) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		*s = SysObjectID{value.Value}
		return nil
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return fmt.Errorf("decoding sysobjectid list: %w", err)
		}
		*s = SysObjectID(list)
		return nil
	default:
		return fmt.Errorf("sysobjectid must be a string or list, got %v", value.Kind)
	}
}

// DDMetricConfig represents a single metric entry in the profile.
// It can be a scalar (has Symbol, no Table) or a table metric (has Table + Symbols).
type DDMetricConfig struct {
	MIB        string        `yaml:"MIB"`
	MetricType string        `yaml:"metric_type"` // gauge, rate, monotonic_count, monotonic_count_and_rate
	Symbol     *DDSymbol     `yaml:"symbol"`       // scalar metric
	Table      *DDTableRef   `yaml:"table"`        // table metric
	Symbols    []DDSymbol    `yaml:"symbols"`       // table columns to collect
	MetricTags []DDMetricTag `yaml:"metric_tags"`   // per-table tag columns
}

// IsScalar returns true if this metric config defines a scalar (non-table) metric.
func (m *DDMetricConfig) IsScalar() bool {
	return m.Table == nil && m.Symbol != nil
}

// DDSymbol represents an OID symbol reference.
type DDSymbol struct {
	OID             string  `yaml:"OID"`
	Name            string  `yaml:"name"`
	ScaleFactor     float64 `yaml:"scale_factor"`
	Format          string  `yaml:"format"`           // mac_address, ip_address — deferred
	ConstantValueOne bool   `yaml:"constant_value_one"` // emit 1 for each row (Datadog counting pattern)
}

// DDTableRef identifies the SNMP table being walked.
type DDTableRef struct {
	OID  string `yaml:"OID"`
	Name string `yaml:"name"`
}

// DDMetricTag resolves tags for table rows. Either column-based (Symbol set)
// or index-based (Index set).
type DDMetricTag struct {
	// Column-based tag: walk this OID column and use the value as the tag.
	Symbol *DDSymbol `yaml:"symbol"`
	Table  string    `yaml:"table"` // optional: cross-table reference name
	Tag    string    `yaml:"tag"`

	// Index-based tag: use the Nth component (1-based) of the row's OID suffix.
	Index int `yaml:"index"`

	// Mapping converts integer values to string labels.
	Mapping map[int]string `yaml:"mapping"`
}

// DDGlobalTag is a profile-level metric tag applied to all metrics from this profile.
type DDGlobalTag struct {
	OID    string `yaml:"OID"`
	Symbol string `yaml:"symbol"`
	Tag    string `yaml:"tag"`
}

// DDMetadata holds device and interface metadata definitions.
type DDMetadata struct {
	Device    *DDMetadataResource `yaml:"device"`
	Interface *DDMetadataResource `yaml:"interface"`
}

// DDMetadataResource describes metadata fields for a resource type.
type DDMetadataResource struct {
	Fields map[string]DDMetadataField `yaml:"fields"`
	IDTags []DDMetricTag             `yaml:"id_tags"`
}

// DDMetadataField defines a single metadata field, sourced from a static value or an OID.
type DDMetadataField struct {
	Value  string    `yaml:"value"`  // static value
	Symbol *DDSymbol `yaml:"symbol"` // OID-sourced value
}

// DDDeviceInfo holds static device classification from the profile.
type DDDeviceInfo struct {
	Vendor string `yaml:"vendor"`
}
