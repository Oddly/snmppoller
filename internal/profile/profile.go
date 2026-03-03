package profile

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Profile struct {
	Name         string           `yaml:"name"`
	SysObjectIDs []string         `yaml:"sys_object_ids"`
	Interfaces   *InterfaceConfig `yaml:"interfaces,omitempty"`
	Sensors      []SensorConfig   `yaml:"sensors,omitempty"`
	IsDefaults   bool             `yaml:"-"` // true for _defaults.yaml
}

type InterfaceConfig struct {
	Counters []string `yaml:"counters"`
	Labels   []string `yaml:"labels"`
}

type SensorConfig struct {
	Name     string            `yaml:"name"`
	OID      string            `yaml:"oid"`
	Type     string            `yaml:"type"` // "scalar" or "table"
	Category string            `yaml:"category"`
	Metric   string            `yaml:"metric"`
	Indexes  map[string]string `yaml:"indexes,omitempty"` // index OID → label name for tables
}

// LoadDir loads all profile YAML files from a directory.
func LoadDir(dir string) ([]*Profile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading profiles dir %s: %w", dir, err)
	}

	var profiles []*Profile
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading profile %s: %w", path, err)
		}

		var p Profile
		if err := yaml.Unmarshal(data, &p); err != nil {
			return nil, fmt.Errorf("parsing profile %s: %w", path, err)
		}

		if entry.Name() == "_defaults.yaml" {
			p.IsDefaults = true
		}

		profiles = append(profiles, &p)
	}

	return profiles, nil
}
