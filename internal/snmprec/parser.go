package snmprec

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

// Record holds a single OID→PDU entry from an snmprec file.
type Record struct {
	OID string
	PDU gosnmp.SnmpPDU
}

// Snapshot holds a sorted set of OID→PDU records parsed from an snmprec file.
type Snapshot struct {
	records []Record
	index   map[string]int // OID → position in records
}

// LoadFile reads and parses an snmprec file from disk.
func LoadFile(path string) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads snmprec-formatted lines from r and returns a Snapshot.
// Each line has the format: OID|type_tag|value
func Parse(r io.Reader) (*Snapshot, error) {
	var records []Record
	scanner := bufio.NewScanner(r)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("line %d: expected OID|type|value, got %q", lineNo, line)
		}

		oid := "." + strings.TrimPrefix(parts[0], ".")
		tag := parts[1]
		raw := parts[2]

		pdu, err := parsePDU(oid, tag, raw)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		records = append(records, Record{OID: oid, PDU: pdu})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	sort.Slice(records, func(i, j int) bool {
		return oidLess(records[i].OID, records[j].OID)
	})

	idx := make(map[string]int, len(records))
	for i, rec := range records {
		idx[rec.OID] = i
	}

	return &Snapshot{records: records, index: idx}, nil
}

// Get returns the PDU for an exact OID match.
func (s *Snapshot) Get(oid string) (gosnmp.SnmpPDU, bool) {
	oid = "." + strings.TrimPrefix(oid, ".")
	i, ok := s.index[oid]
	if !ok {
		return gosnmp.SnmpPDU{}, false
	}
	return s.records[i].PDU, true
}

// WalkColumn returns all PDUs whose OID starts with the given column prefix,
// keyed by the index suffix (the part after the prefix dot).
func (s *Snapshot) WalkColumn(columnOID string) map[string]gosnmp.SnmpPDU {
	columnOID = "." + strings.TrimPrefix(columnOID, ".")
	prefix := columnOID + "."
	result := make(map[string]gosnmp.SnmpPDU)
	for _, rec := range s.records {
		if strings.HasPrefix(rec.OID, prefix) {
			idx := strings.TrimPrefix(rec.OID, prefix)
			result[idx] = rec.PDU
		}
	}
	return result
}

// parsePDU converts an snmprec type tag and raw value into a gosnmp.SnmpPDU.
func parsePDU(oid, tag, raw string) (gosnmp.SnmpPDU, error) {
	pdu := gosnmp.SnmpPDU{Name: oid}

	switch tag {
	case "2": // INTEGER
		v, err := strconv.Atoi(raw)
		if err != nil {
			return pdu, fmt.Errorf("tag 2 (INTEGER): %w", err)
		}
		pdu.Type = gosnmp.Integer
		pdu.Value = v

	case "4": // OCTET STRING (text)
		pdu.Type = gosnmp.OctetString
		pdu.Value = []byte(raw)

	case "4x": // OCTET STRING (hex-encoded)
		b, err := hex.DecodeString(raw)
		if err != nil {
			return pdu, fmt.Errorf("tag 4x (hex OCTET STRING): %w", err)
		}
		pdu.Type = gosnmp.OctetString
		pdu.Value = b

	case "6": // OBJECT IDENTIFIER
		pdu.Type = gosnmp.ObjectIdentifier
		pdu.Value = raw

	case "65": // Counter32
		v, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return pdu, fmt.Errorf("tag 65 (Counter32): %w", err)
		}
		pdu.Type = gosnmp.Counter32
		pdu.Value = uint(v)

	case "66": // Gauge32
		v, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return pdu, fmt.Errorf("tag 66 (Gauge32): %w", err)
		}
		pdu.Type = gosnmp.Gauge32
		pdu.Value = uint(v)

	case "67": // TimeTicks
		v, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return pdu, fmt.Errorf("tag 67 (TimeTicks): %w", err)
		}
		pdu.Type = gosnmp.TimeTicks
		pdu.Value = uint32(v)

	case "70": // Counter64
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return pdu, fmt.Errorf("tag 70 (Counter64): %w", err)
		}
		pdu.Type = gosnmp.Counter64
		pdu.Value = uint64(v)

	default:
		return pdu, fmt.Errorf("unsupported type tag %q", tag)
	}

	return pdu, nil
}

// oidLess compares two dotted OID strings numerically.
func oidLess(a, b string) bool {
	aParts := strings.Split(strings.TrimPrefix(a, "."), ".")
	bParts := strings.Split(strings.TrimPrefix(b, "."), ".")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		ai, _ := strconv.Atoi(aParts[i])
		bi, _ := strconv.Atoi(bParts[i])
		if ai != bi {
			return ai < bi
		}
	}
	return len(aParts) < len(bParts)
}
