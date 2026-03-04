package config

import (
	"fmt"
	"os"
	"regexp"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	OTLP               OTLPConfig      `yaml:"otlp"`
	Discovery          DiscoveryConfig  `yaml:"discovery"`
	CollectionInterval time.Duration    `yaml:"collection_interval"`
	Timeout            time.Duration    `yaml:"timeout"`
	Retries            int              `yaml:"retries"`
	ProfilesDir        string           `yaml:"profiles_dir"`
	Counters           CountersConfig   `yaml:"counters"`
	SNMP               SNMPConfig       `yaml:"snmp"`
	InterfaceFilter    InterfaceFilter  `yaml:"interface_filter"`
	Metrics            MetricsConfig    `yaml:"metrics"`
}

type MetricsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

type OTLPConfig struct {
	Endpoint          string        `yaml:"endpoint"`
	Insecure          bool          `yaml:"insecure"`
	TLS               TLSConfig     `yaml:"tls"`
	MaxRetries        int           `yaml:"max_retries"`
	RetryInitialDelay time.Duration `yaml:"retry_initial_delay"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type DiscoveryConfig struct {
	Networks          []NetworkConfig `yaml:"networks"`
	Devices           []DeviceConfig  `yaml:"devices"`
	DiscoveryInterval time.Duration   `yaml:"discovery_interval"`
}

type NetworkConfig struct {
	CIDR          string `yaml:"cidr"`
	Community     string `yaml:"community"`
	Version       string `yaml:"version"`
	SecurityLevel string `yaml:"security_level"`
	User          string `yaml:"user"`
	AuthProtocol  string `yaml:"auth_protocol"`
	AuthPassword  string `yaml:"auth_password"`
	PrivProtocol  string `yaml:"priv_protocol"`
	PrivPassword  string `yaml:"priv_password"`
}

type DeviceConfig struct {
	Endpoint      string `yaml:"endpoint"`
	Community     string `yaml:"community"`
	Version       string `yaml:"version"`
	SecurityLevel string `yaml:"security_level"`
	User          string `yaml:"user"`
	AuthProtocol  string `yaml:"auth_protocol"`
	AuthPassword  string `yaml:"auth_password"`
	PrivProtocol  string `yaml:"priv_protocol"`
	PrivPassword  string `yaml:"priv_password"`
}

type CountersConfig struct {
	ComputeRate        bool   `yaml:"compute_rate"`
	RateUnit           string `yaml:"rate_unit"`
	SuppressFirstValue bool   `yaml:"suppress_first_value"`
}

type SNMPConfig struct {
	GetBulk      GetBulkConfig      `yaml:"getbulk"`
	Availability AvailabilityConfig `yaml:"availability"`
	Polling      PollingConfig      `yaml:"polling"`
}

type GetBulkConfig struct {
	MaxRepetitions      int           `yaml:"max_repetitions"`
	AutoReduceOnTooBig  bool          `yaml:"auto_reduce_on_toobig"`
	WalkTimeout         time.Duration `yaml:"walk_timeout"`
	MaxOIDsPerWalk      int           `yaml:"max_oids_per_walk"`
}

type AvailabilityConfig struct {
	UnreachableThreshold int           `yaml:"unreachable_threshold"`
	UnreachableInterval  time.Duration `yaml:"unreachable_interval"`
	ProbeTimeout         time.Duration `yaml:"probe_timeout"`
}

type PollingConfig struct {
	MaxConcurrentDevices int  `yaml:"max_concurrent_devices"`
	Stagger              bool `yaml:"stagger"`
}

type InterfaceFilter struct {
	ExcludeTypes        []int    `yaml:"exclude_types"`
	ExcludeNamesRegex   []string `yaml:"exclude_names_regex"`
	ExcludeOperDown     bool     `yaml:"exclude_oper_down"`
	SkipCountersForDown bool     `yaml:"skip_counters_for_down"`

	// Compiled regexes (not serialized)
	compiledNameRegex []*regexp.Regexp
}

// CompiledNameRegex returns the compiled regex patterns, compiling them on first access.
func (f *InterfaceFilter) CompiledNameRegex() ([]*regexp.Regexp, error) {
	if f.compiledNameRegex != nil {
		return f.compiledNameRegex, nil
	}
	for _, pattern := range f.ExcludeNamesRegex {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude_names_regex %q: %w", pattern, err)
		}
		f.compiledNameRegex = append(f.compiledNameRegex, re)
	}
	return f.compiledNameRegex, nil
}

var envVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}

	// Substitute ${ENV_VAR} references
	data = envVarRe.ReplaceAllFunc(data, func(match []byte) []byte {
		name := envVarRe.FindSubmatch(match)[1]
		if val, ok := os.LookupEnv(string(name)); ok {
			return []byte(val)
		}
		return match
	})

	cfg := &Config{
		// Defaults
		CollectionInterval: 60 * time.Second,
		Timeout:            10 * time.Second,
		Retries:            2,
		ProfilesDir:        "",
		OTLP: OTLPConfig{
			MaxRetries:        3,
			RetryInitialDelay: 500 * time.Millisecond,
		},
		Metrics: MetricsConfig{
			Enabled: true,
			Listen:  ":9116",
		},
		Counters: CountersConfig{
			ComputeRate:        true,
			RateUnit:           "per_second",
			SuppressFirstValue: true,
		},
		SNMP: SNMPConfig{
			GetBulk: GetBulkConfig{
				MaxRepetitions:     25,
				AutoReduceOnTooBig: true,
				WalkTimeout:        30 * time.Second,
				MaxOIDsPerWalk:     10000,
			},
			Availability: AvailabilityConfig{
				UnreachableThreshold: 3,
				UnreachableInterval:  5 * time.Minute,
				ProbeTimeout:         3 * time.Second,
			},
			Polling: PollingConfig{
				MaxConcurrentDevices: 50,
				Stagger:              true,
			},
		},
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	if cfg.OTLP.Endpoint == "" {
		return nil, fmt.Errorf("otlp.endpoint is required")
	}

	if cfg.Discovery.DiscoveryInterval == 0 && len(cfg.Discovery.Networks) > 0 {
		cfg.Discovery.DiscoveryInterval = 5 * time.Minute
	}

	return cfg, nil
}
