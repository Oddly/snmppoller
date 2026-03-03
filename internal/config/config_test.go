package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad_Basic(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	content := `
otlp:
  endpoint: "localhost:4317"
  insecure: true
discovery:
  devices:
    - endpoint: "udp://10.0.0.1:161"
      community: "public"
      version: "v2c"
collection_interval: 30s
timeout: 5s
retries: 3
profiles_dir: "/etc/snmppoller/profiles"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.OTLP.Endpoint != "localhost:4317" {
		t.Errorf("expected endpoint localhost:4317, got %s", cfg.OTLP.Endpoint)
	}
	if !cfg.OTLP.Insecure {
		t.Error("expected insecure=true")
	}
	if cfg.CollectionInterval != 30*time.Second {
		t.Errorf("expected 30s, got %s", cfg.CollectionInterval)
	}
	if cfg.Timeout != 5*time.Second {
		t.Errorf("expected 5s, got %s", cfg.Timeout)
	}
	if cfg.Retries != 3 {
		t.Errorf("expected retries=3, got %d", cfg.Retries)
	}
	if len(cfg.Discovery.Devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(cfg.Discovery.Devices))
	}
	if cfg.Discovery.Devices[0].Community != "public" {
		t.Errorf("expected community=public, got %s", cfg.Discovery.Devices[0].Community)
	}
}

func TestLoad_EnvSubstitution(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	os.Setenv("TEST_SNMP_COMMUNITY", "secret_community")
	defer os.Unsetenv("TEST_SNMP_COMMUNITY")

	content := `
otlp:
  endpoint: "localhost:4317"
discovery:
  devices:
    - endpoint: "udp://10.0.0.1:161"
      community: "${TEST_SNMP_COMMUNITY}"
      version: "v2c"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Discovery.Devices[0].Community != "secret_community" {
		t.Errorf("expected community=secret_community, got %s", cfg.Discovery.Devices[0].Community)
	}
}

func TestLoad_Defaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	content := `
otlp:
  endpoint: "localhost:4317"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.CollectionInterval != 60*time.Second {
		t.Errorf("expected default 60s, got %s", cfg.CollectionInterval)
	}
	if cfg.Timeout != 10*time.Second {
		t.Errorf("expected default 10s, got %s", cfg.Timeout)
	}
	if !cfg.Counters.SuppressFirstValue {
		t.Error("expected default suppress_first_value=true")
	}
	if cfg.SNMP.GetBulk.MaxRepetitions != 25 {
		t.Errorf("expected default max_repetitions=25, got %d", cfg.SNMP.GetBulk.MaxRepetitions)
	}
}

func TestLoad_MissingEndpoint(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	content := `
discovery:
  devices: []
`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := Load(cfgPath)
	if err == nil {
		t.Fatal("expected error for missing otlp.endpoint")
	}
}
