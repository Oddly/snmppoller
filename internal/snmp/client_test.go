package snmp

import (
	"testing"

	"github.com/gosnmp/gosnmp"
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
