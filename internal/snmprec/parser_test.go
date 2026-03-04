package snmprec

import (
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestParse_Integer(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.2.2.1.3.1|2|6\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.2.2.1.3.1")
	if !ok {
		t.Fatal("OID not found")
	}
	if pdu.Type != gosnmp.Integer {
		t.Fatalf("expected Integer, got %v", pdu.Type)
	}
	if pdu.Value.(int) != 6 {
		t.Fatalf("expected 6, got %v", pdu.Value)
	}
}

func TestParse_OctetString(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.1.5.0|4|sw-lab-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.1.5.0")
	if !ok {
		t.Fatal("OID not found")
	}
	if pdu.Type != gosnmp.OctetString {
		t.Fatalf("expected OctetString, got %v", pdu.Type)
	}
	if string(pdu.Value.([]byte)) != "sw-lab-01" {
		t.Fatalf("expected sw-lab-01, got %s", pdu.Value)
	}
}

func TestParse_HexOctetString(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.1.5.0|4x|48454c4c4f\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.1.5.0")
	if !ok {
		t.Fatal("OID not found")
	}
	if string(pdu.Value.([]byte)) != "HELLO" {
		t.Fatalf("expected HELLO, got %s", pdu.Value)
	}
}

func TestParse_ObjectIdentifier(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.1.2.0|6|1.3.6.1.4.1.9.1.516\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.1.2.0")
	if !ok {
		t.Fatal("OID not found")
	}
	if pdu.Type != gosnmp.ObjectIdentifier {
		t.Fatalf("expected ObjectIdentifier, got %v", pdu.Type)
	}
	if pdu.Value.(string) != "1.3.6.1.4.1.9.1.516" {
		t.Fatalf("unexpected value %v", pdu.Value)
	}
}

func TestParse_Counter32(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.2.2.1.14.1|65|5\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.2.2.1.14.1")
	if !ok {
		t.Fatal("OID not found")
	}
	if pdu.Type != gosnmp.Counter32 {
		t.Fatalf("expected Counter32, got %v", pdu.Type)
	}
	if pdu.Value.(uint) != 5 {
		t.Fatalf("expected 5, got %v", pdu.Value)
	}
}

func TestParse_Gauge32(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.31.1.1.1.15.1|66|1000\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.31.1.1.1.15.1")
	if !ok {
		t.Fatal("OID not found")
	}
	if pdu.Type != gosnmp.Gauge32 {
		t.Fatalf("expected Gauge32, got %v", pdu.Type)
	}
	if pdu.Value.(uint) != 1000 {
		t.Fatalf("expected 1000, got %v", pdu.Value)
	}
}

func TestParse_TimeTicks(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.1.3.0|67|123456789\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.1.3.0")
	if !ok {
		t.Fatal("OID not found")
	}
	if pdu.Type != gosnmp.TimeTicks {
		t.Fatalf("expected TimeTicks, got %v", pdu.Type)
	}
	if pdu.Value.(uint32) != 123456789 {
		t.Fatalf("expected 123456789, got %v", pdu.Value)
	}
}

func TestParse_Counter64(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.31.1.1.1.6.1|70|1234567890123\n"))
	if err != nil {
		t.Fatal(err)
	}
	pdu, ok := snap.Get(".1.3.6.1.2.1.31.1.1.1.6.1")
	if !ok {
		t.Fatal("OID not found")
	}
	if pdu.Type != gosnmp.Counter64 {
		t.Fatalf("expected Counter64, got %v", pdu.Type)
	}
	if pdu.Value.(uint64) != 1234567890123 {
		t.Fatalf("expected 1234567890123, got %v", pdu.Value)
	}
}

func TestGet_NotFound(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.1.3.0|67|100\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, ok := snap.Get(".1.3.6.1.99.99.99")
	if ok {
		t.Fatal("expected not found")
	}
}

func TestGet_NormalizesOID(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.1.3.0|67|100\n"))
	if err != nil {
		t.Fatal(err)
	}
	// Without leading dot — should still match
	_, ok := snap.Get("1.3.6.1.2.1.1.3.0")
	if !ok {
		t.Fatal("expected to find OID without leading dot")
	}
}

func TestWalkColumn(t *testing.T) {
	input := `1.3.6.1.2.1.2.2.1.8.1|2|1
1.3.6.1.2.1.2.2.1.8.2|2|1
1.3.6.1.2.1.2.2.1.8.3|2|2
1.3.6.1.2.1.2.2.1.8.4|2|1
1.3.6.1.2.1.2.2.1.3.1|2|6
`
	snap, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}

	result := snap.WalkColumn(".1.3.6.1.2.1.2.2.1.8")
	if len(result) != 4 {
		t.Fatalf("expected 4 rows, got %d", len(result))
	}

	// Check index 3 is oper_status=2 (down)
	pdu := result["3"]
	if pdu.Value.(int) != 2 {
		t.Fatalf("expected ifOperStatus.3=2, got %v", pdu.Value)
	}
}

func TestWalkColumn_Empty(t *testing.T) {
	snap, err := Parse(strings.NewReader("1.3.6.1.2.1.1.3.0|67|100\n"))
	if err != nil {
		t.Fatal(err)
	}
	result := snap.WalkColumn(".1.3.6.1.99")
	if len(result) != 0 {
		t.Fatalf("expected empty result, got %d entries", len(result))
	}
}

func TestLoadFile_CiscoSwitch(t *testing.T) {
	snap, err := LoadFile("../../test/snmprec/cisco-switch.snmprec")
	if err != nil {
		t.Fatal(err)
	}

	// Check sysUpTime
	pdu, ok := snap.Get(".1.3.6.1.2.1.1.3.0")
	if !ok {
		t.Fatal("sysUpTime not found")
	}
	if pdu.Value.(uint32) != 123456789 {
		t.Fatalf("expected sysUpTime 123456789, got %v", pdu.Value)
	}

	// Check sysName
	pdu, ok = snap.Get(".1.3.6.1.2.1.1.5.0")
	if !ok {
		t.Fatal("sysName not found")
	}
	if string(pdu.Value.([]byte)) != "sw-lab-01.example.com" {
		t.Fatalf("unexpected sysName %v", pdu.Value)
	}

	// Walk ifName — should have 4 entries
	ifNames := snap.WalkColumn(".1.3.6.1.2.1.31.1.1.1.1")
	if len(ifNames) != 4 {
		t.Fatalf("expected 4 ifName entries, got %d", len(ifNames))
	}
	if string(ifNames["1"].Value.([]byte)) != "GigabitEthernet1/0/1" {
		t.Fatalf("unexpected ifName.1: %v", ifNames["1"].Value)
	}

	// Walk ifHCInOctets — should have 4 entries, all Counter64
	octets := snap.WalkColumn(".1.3.6.1.2.1.31.1.1.1.6")
	if len(octets) != 4 {
		t.Fatalf("expected 4 ifHCInOctets entries, got %d", len(octets))
	}
	if octets["1"].Value.(uint64) != 1234567890123 {
		t.Fatalf("unexpected ifHCInOctets.1: %v", octets["1"].Value)
	}
}
