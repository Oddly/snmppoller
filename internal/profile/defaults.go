package profile

// BuiltinSensors returns the default sensors applied to all devices.
// These are embedded in the binary so no _defaults.yaml is needed.
func BuiltinSensors() []SensorConfig {
	return []SensorConfig{
		{
			Name:     "sysUpTime",
			OID:      ".1.3.6.1.2.1.1.3.0",
			Type:     "scalar",
			Category: "availability",
			Metric:   "device.uptime",
		},
	}
}

// BuiltinGeneric returns a generic profile that matches any SNMP device.
// Used when no profiles_dir is configured or no vendor profile matches.
// Does not include sensors — defaults are merged in by Matcher.Match().
func BuiltinGeneric() *Profile {
	return &Profile{
		Name:         "generic",
		SysObjectIDs: []string{".1.3."},
	}
}
