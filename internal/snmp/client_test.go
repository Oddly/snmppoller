package snmp

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"
)

func TestParseSecurityLevel(t *testing.T) {
	tests := []struct {
		input string
		want  gosnmp.SnmpV3MsgFlags
	}{
		{"noAuthNoPriv", gosnmp.NoAuthNoPriv},
		{"authNoPriv", gosnmp.AuthNoPriv},
		{"authPriv", gosnmp.AuthPriv},
		// case-insensitive
		{"AUTHPRIV", gosnmp.AuthPriv},
		{"AuthNoPriv", gosnmp.AuthNoPriv},
		// unknown defaults to noAuthNoPriv
		{"invalid", gosnmp.NoAuthNoPriv},
		{"", gosnmp.NoAuthNoPriv},
	}
	for _, tt := range tests {
		got := ParseSecurityLevel(tt.input)
		if got != tt.want {
			t.Errorf("ParseSecurityLevel(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestParseAuthProtocol(t *testing.T) {
	tests := []struct {
		input string
		want  gosnmp.SnmpV3AuthProtocol
	}{
		{"MD5", gosnmp.MD5},
		{"SHA", gosnmp.SHA},
		{"SHA224", gosnmp.SHA224},
		{"SHA256", gosnmp.SHA256},
		{"SHA384", gosnmp.SHA384},
		{"SHA512", gosnmp.SHA512},
		// case-insensitive
		{"sha256", gosnmp.SHA256},
		{"md5", gosnmp.MD5},
		// unknown defaults to NoAuth
		{"", gosnmp.NoAuth},
		{"HMAC", gosnmp.NoAuth},
	}
	for _, tt := range tests {
		got := ParseAuthProtocol(tt.input)
		if got != tt.want {
			t.Errorf("ParseAuthProtocol(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestParsePrivProtocol(t *testing.T) {
	tests := []struct {
		input string
		want  gosnmp.SnmpV3PrivProtocol
	}{
		{"DES", gosnmp.DES},
		{"AES", gosnmp.AES},
		{"AES192", gosnmp.AES192},
		{"AES256", gosnmp.AES256},
		{"AES192C", gosnmp.AES192C},
		{"AES256C", gosnmp.AES256C},
		// case-insensitive
		{"aes", gosnmp.AES},
		{"des", gosnmp.DES},
		// unknown defaults to NoPriv
		{"", gosnmp.NoPriv},
		{"3DES", gosnmp.NoPriv},
	}
	for _, tt := range tests {
		got := ParsePrivProtocol(tt.input)
		if got != tt.want {
			t.Errorf("ParsePrivProtocol(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestNewClient_V3USM(t *testing.T) {
	c := NewClient(ClientConfig{
		Target:  "10.0.0.1",
		Port:    161,
		Version: gosnmp.Version3,
		V3: &V3Params{
			SecurityLevel: "authPriv",
			User:          "testuser",
			AuthProtocol:  "SHA256",
			AuthPassword:  "authpass123",
			PrivProtocol:  "AES256",
			PrivPassword:  "privpass456",
		},
	}, zap.NewNop())

	if c.snmp.SecurityModel != gosnmp.UserSecurityModel {
		t.Errorf("SecurityModel = %v, want UserSecurityModel", c.snmp.SecurityModel)
	}
	if c.snmp.MsgFlags != gosnmp.AuthPriv {
		t.Errorf("MsgFlags = %v, want AuthPriv", c.snmp.MsgFlags)
	}
	usp, ok := c.snmp.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok {
		t.Fatal("SecurityParameters is not *UsmSecurityParameters")
	}
	if usp.UserName != "testuser" {
		t.Errorf("UserName = %q, want %q", usp.UserName, "testuser")
	}
	if usp.AuthenticationProtocol != gosnmp.SHA256 {
		t.Errorf("AuthenticationProtocol = %v, want SHA256", usp.AuthenticationProtocol)
	}
	if usp.AuthenticationPassphrase != "authpass123" {
		t.Errorf("AuthenticationPassphrase = %q, want %q", usp.AuthenticationPassphrase, "authpass123")
	}
	if usp.PrivacyProtocol != gosnmp.AES256 {
		t.Errorf("PrivacyProtocol = %v, want AES256", usp.PrivacyProtocol)
	}
	if usp.PrivacyPassphrase != "privpass456" {
		t.Errorf("PrivacyPassphrase = %q, want %q", usp.PrivacyPassphrase, "privpass456")
	}
}

func TestNewClient_V3AuthNoPriv(t *testing.T) {
	c := NewClient(ClientConfig{
		Target:  "10.0.0.1",
		Port:    161,
		Version: gosnmp.Version3,
		V3: &V3Params{
			SecurityLevel: "authNoPriv",
			User:          "authonly",
			AuthProtocol:  "SHA",
			AuthPassword:  "myauthpass",
		},
	}, zap.NewNop())

	if c.snmp.MsgFlags != gosnmp.AuthNoPriv {
		t.Errorf("MsgFlags = %v, want AuthNoPriv", c.snmp.MsgFlags)
	}
	usp := c.snmp.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if usp.PrivacyProtocol != gosnmp.NoPriv {
		t.Errorf("PrivacyProtocol = %v, want NoPriv", usp.PrivacyProtocol)
	}
}

func TestNewClient_V3NoParams(t *testing.T) {
	c := NewClient(ClientConfig{
		Target:  "10.0.0.1",
		Port:    161,
		Version: gosnmp.Version3,
	}, zap.NewNop())

	if c.snmp.SecurityParameters != nil {
		t.Error("SecurityParameters should be nil when V3Params not provided")
	}
}

func TestNewClient_WalkTimeoutDefault(t *testing.T) {
	c := NewClient(ClientConfig{
		Target: "10.0.0.1",
		Port:   161,
	}, zap.NewNop())

	if c.walkTimeout != 30*time.Second {
		t.Errorf("walkTimeout = %v, want 30s", c.walkTimeout)
	}
}

func TestNewClient_WalkTimeoutCustom(t *testing.T) {
	c := NewClient(ClientConfig{
		Target:      "10.0.0.1",
		Port:        161,
		WalkTimeout: 5 * time.Second,
	}, zap.NewNop())

	if c.walkTimeout != 5*time.Second {
		t.Errorf("walkTimeout = %v, want 5s", c.walkTimeout)
	}
}

func TestWalkColumn_Timeout(t *testing.T) {
	// Create a UDP listener that accepts packets but never responds.
	// gosnmp will block waiting for a response until its own Timeout,
	// but our walkTimeout fires first.
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	addr := ln.LocalAddr().(*net.UDPAddr)
	c := NewClient(ClientConfig{
		Target:      "127.0.0.1",
		Port:        uint16(addr.Port),
		Community:   "public",
		Version:     gosnmp.Version2c,
		Timeout:     5 * time.Second,
		Retries:     0,
		WalkTimeout: 150 * time.Millisecond,
	}, zap.NewNop())

	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	start := time.Now()
	_, err = c.WalkColumn(".1.3.6.1.2.1.2.2.1.2")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("expected timeout error, got: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("walk took %v, expected ~150ms", elapsed)
	}
}
