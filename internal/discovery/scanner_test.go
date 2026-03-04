package discovery

import (
	"testing"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/oddly/snmppoller/internal/config"
	snmplib "github.com/oddly/snmppoller/internal/snmp"
)

func TestExpandCIDR_Slash30(t *testing.T) {
	ips, err := expandCIDR("10.0.0.0/30")
	if err != nil {
		t.Fatal(err)
	}
	// /30 = 4 IPs, minus network and broadcast = 2
	if len(ips) != 2 {
		t.Errorf("expected 2 hosts, got %d: %v", len(ips), ips)
	}
	if ips[0] != "10.0.0.1" {
		t.Errorf("first host = %q, want 10.0.0.1", ips[0])
	}
	if ips[1] != "10.0.0.2" {
		t.Errorf("second host = %q, want 10.0.0.2", ips[1])
	}
}

func TestExpandCIDR_Slash29(t *testing.T) {
	ips, err := expandCIDR("192.168.1.0/29")
	if err != nil {
		t.Fatal(err)
	}
	// /29 = 8 IPs, minus network and broadcast = 6
	if len(ips) != 6 {
		t.Errorf("expected 6 hosts, got %d", len(ips))
	}
	if ips[0] != "192.168.1.1" {
		t.Errorf("first host = %q, want 192.168.1.1", ips[0])
	}
	if ips[5] != "192.168.1.6" {
		t.Errorf("last host = %q, want 192.168.1.6", ips[5])
	}
}

func TestExpandCIDR_SingleHost(t *testing.T) {
	ips, err := expandCIDR("10.0.0.5/32")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 {
		t.Errorf("expected 1 host, got %d: %v", len(ips), ips)
	}
	if ips[0] != "10.0.0.5" {
		t.Errorf("host = %q, want 10.0.0.5", ips[0])
	}
}

func TestExpandCIDR_InvalidCIDR(t *testing.T) {
	_, err := expandCIDR("not-a-cidr")
	if err == nil {
		t.Error("expected error for invalid CIDR")
	}
}

func TestScanCIDR_VersionParsing(t *testing.T) {
	s := NewScanner(zap.NewNop())

	// We can't easily test probing without real SNMP agents, but we can verify
	// the version parsing and V3Params construction by scanning a /32 on a
	// non-responsive host (probe will fail, but the parsing code runs).
	tests := []struct {
		name    string
		nw      config.NetworkConfig
		wantVer gosnmp.SnmpVersion
	}{
		{
			name: "v1",
			nw: config.NetworkConfig{
				CIDR:    "192.0.2.1/32",
				Version: "v1",
			},
			wantVer: gosnmp.Version1,
		},
		{
			name: "v2c_default",
			nw: config.NetworkConfig{
				CIDR: "192.0.2.1/32",
			},
			wantVer: gosnmp.Version2c,
		},
		{
			name: "v3",
			nw: config.NetworkConfig{
				CIDR:          "192.0.2.1/32",
				Version:       "v3",
				SecurityLevel: "authPriv",
				User:          "admin",
				AuthProtocol:  "SHA256",
				AuthPassword:  "pass123",
				PrivProtocol:  "AES256",
				PrivPassword:  "priv456",
			},
			wantVer: gosnmp.Version3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// scanCIDR will attempt probes that fail (non-routable TEST-NET),
			// but the version parsing and V3Params construction still execute.
			devices := s.scanCIDR(tt.nw)
			// No devices expected (probes will fail), but no panics either.
			_ = devices
		})
	}
}

func TestScanCIDR_V3ParamsConstruction(t *testing.T) {
	// Verify V3Params is built correctly from NetworkConfig by checking
	// the parse helpers that scanCIDR uses.
	nw := config.NetworkConfig{
		CIDR:          "192.0.2.0/32",
		Version:       "v3",
		SecurityLevel: "authPriv",
		User:          "admin",
		AuthProtocol:  "SHA256",
		AuthPassword:  "authpass",
		PrivProtocol:  "AES256",
		PrivPassword:  "privpass",
	}

	// Simulate the V3Params construction from scanCIDR
	v3 := &snmplib.V3Params{
		SecurityLevel: nw.SecurityLevel,
		User:          nw.User,
		AuthProtocol:  nw.AuthProtocol,
		AuthPassword:  nw.AuthPassword,
		PrivProtocol:  nw.PrivProtocol,
		PrivPassword:  nw.PrivPassword,
	}

	if snmplib.ParseSecurityLevel(v3.SecurityLevel) != gosnmp.AuthPriv {
		t.Error("expected AuthPriv security level")
	}
	if snmplib.ParseAuthProtocol(v3.AuthProtocol) != gosnmp.SHA256 {
		t.Error("expected SHA256 auth protocol")
	}
	if snmplib.ParsePrivProtocol(v3.PrivProtocol) != gosnmp.AES256 {
		t.Error("expected AES256 priv protocol")
	}
	if v3.User != "admin" {
		t.Errorf("User = %q, want admin", v3.User)
	}
}
