package snmp

import "github.com/gosnmp/gosnmp"

// ColumnWalker is satisfied by anything that can walk a single SNMP column.
type ColumnWalker interface {
	WalkColumn(columnOID string) (map[string]gosnmp.SnmpPDU, error)
}

// WalkTable walks multiple column OIDs and returns a table indexed by row index.
// Returns: index → (columnOID → PDU)
func WalkTable(client ColumnWalker, columnOIDs []string) (map[string]map[string]gosnmp.SnmpPDU, error) {
	table := make(map[string]map[string]gosnmp.SnmpPDU)

	for _, col := range columnOIDs {
		rows, err := client.WalkColumn(col)
		if err != nil {
			return nil, err
		}
		for idx, pdu := range rows {
			if table[idx] == nil {
				table[idx] = make(map[string]gosnmp.SnmpPDU)
			}
			table[idx][col] = pdu
		}
	}

	return table, nil
}

// Indices returns all unique row indices from a table walk result.
func Indices(table map[string]map[string]gosnmp.SnmpPDU) []string {
	indices := make([]string, 0, len(table))
	for idx := range table {
		indices = append(indices, idx)
	}
	return indices
}
