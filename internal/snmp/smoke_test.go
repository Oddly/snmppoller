//go:build smoke

package snmp

import (
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"
)

// Run with: go test -tags smoke -run TestSmoke ./internal/snmp/
// Requires snmpsim running on localhost:1161 (docker compose up)

func TestSmoke_SNMPGet(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	client := NewClient(ClientConfig{
		Target:         "localhost",
		Port:           1161,
		Community:      "cisco-switch",
		Version:        gosnmp.Version2c,
		Timeout:        5 * time.Second,
		Retries:        1,
		MaxRepetitions: 10,
	}, logger)

	if err := client.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	// GET sysObjectID
	pkt, err := client.Get([]string{".1.3.6.1.2.1.1.2.0"})
	if err != nil {
		t.Fatalf("GET sysObjectID: %v", err)
	}
	if len(pkt.Variables) == 0 {
		t.Fatal("empty response")
	}
	t.Logf("sysObjectID: %v", pkt.Variables[0].Value)

	// GET sysName
	pkt, err = client.Get([]string{".1.3.6.1.2.1.1.5.0"})
	if err != nil {
		t.Fatalf("GET sysName: %v", err)
	}
	t.Logf("sysName: %v", pkt.Variables[0].Value)
}

func TestSmoke_WalkColumn(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	client := NewClient(ClientConfig{
		Target:         "localhost",
		Port:           1161,
		Community:      "cisco-switch",
		Version:        gosnmp.Version2c,
		Timeout:        5 * time.Second,
		Retries:        1,
		MaxRepetitions: 10,
	}, logger)

	if err := client.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	// Walk ifName
	result, err := client.WalkColumn(".1.3.6.1.2.1.31.1.1.1.1")
	if err != nil {
		t.Fatalf("WalkColumn ifName: %v", err)
	}

	if len(result) == 0 {
		t.Fatal("no interfaces found")
	}

	for idx, pdu := range result {
		t.Logf("ifName[%s] = %v", idx, pdu.Value)
	}
}

func TestSmoke_WalkTable(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	client := NewClient(ClientConfig{
		Target:         "localhost",
		Port:           1161,
		Community:      "cisco-switch",
		Version:        gosnmp.Version2c,
		Timeout:        5 * time.Second,
		Retries:        1,
		MaxRepetitions: 10,
	}, logger)

	if err := client.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	table, err := WalkTable(client, []string{
		".1.3.6.1.2.1.31.1.1.1.1",  // ifName
		".1.3.6.1.2.1.2.2.1.8",     // ifOperStatus
		".1.3.6.1.2.1.31.1.1.1.6",  // ifHCInOctets
	})
	if err != nil {
		t.Fatalf("WalkTable: %v", err)
	}

	for idx, row := range table {
		t.Logf("index=%s cols=%d", idx, len(row))
		for oid, pdu := range row {
			t.Logf("  %s = %v (type %d)", oid, pdu.Value, pdu.Type)
		}
	}
}
