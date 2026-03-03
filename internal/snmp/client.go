package snmp

import (
	"fmt"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"
)

// Client wraps gosnmp with adaptive GETBULK and retry logic.
type Client struct {
	snmp   *gosnmp.GoSNMP
	logger *zap.Logger

	// Adaptive max-repetitions state
	maxReps       uint32
	maxRepsCeiling uint32
	autoReduce    bool
}

// ClientConfig holds parameters for creating an SNMP client.
type ClientConfig struct {
	Target         string
	Port           uint16
	Community      string
	Version        gosnmp.SnmpVersion
	Timeout        time.Duration
	Retries        int
	MaxRepetitions uint32
	AutoReduce     bool
}

func NewClient(cfg ClientConfig, logger *zap.Logger) *Client {
	maxReps := cfg.MaxRepetitions
	if maxReps == 0 {
		maxReps = 25
	}

	s := &gosnmp.GoSNMP{
		Target:         cfg.Target,
		Port:           cfg.Port,
		Community:      cfg.Community,
		Version:        cfg.Version,
		Timeout:        cfg.Timeout,
		Retries:        cfg.Retries,
		MaxRepetitions: maxReps,
	}

	return &Client{
		snmp:           s,
		logger:         logger,
		maxReps:        maxReps,
		maxRepsCeiling: maxReps,
		autoReduce:     cfg.AutoReduce,
	}
}

func (c *Client) Connect() error {
	return c.snmp.Connect()
}

func (c *Client) Close() error {
	if c.snmp.Conn != nil {
		return c.snmp.Conn.Close()
	}
	return nil
}

// Get performs an SNMP GET for the given OIDs.
func (c *Client) Get(oids []string) (*gosnmp.SnmpPacket, error) {
	pkt, err := c.snmp.Get(oids)
	if err != nil {
		return nil, fmt.Errorf("SNMP GET %v: %w", oids, err)
	}
	return pkt, nil
}

// WalkColumn performs a GETBULK walk of a single column OID.
// Returns a map of index suffix → PDU.
func (c *Client) WalkColumn(columnOID string) (map[string]gosnmp.SnmpPDU, error) {
	result := make(map[string]gosnmp.SnmpPDU)

	err := c.snmp.BulkWalk(columnOID, func(pdu gosnmp.SnmpPDU) error {
		// Extract index: everything after columnOID prefix
		if !strings.HasPrefix(pdu.Name, columnOID) {
			// Out of column — BulkWalk handles stopping
			return nil
		}
		idx := strings.TrimPrefix(pdu.Name, columnOID)
		idx = strings.TrimPrefix(idx, ".")
		if idx == "" {
			return nil
		}
		result[idx] = pdu
		return nil
	})
	if err != nil {
		// Check for tooBig and adapt
		if c.autoReduce && isTooBig(err) {
			c.logger.Warn("GETBULK tooBig, reducing max-repetitions",
				zap.Uint32("old", c.maxReps),
				zap.String("oid", columnOID),
			)
			c.maxReps = 1
			c.snmp.MaxRepetitions = c.maxReps
			// Retry with reduced repetitions
			result = make(map[string]gosnmp.SnmpPDU)
			err = c.snmp.BulkWalk(columnOID, func(pdu gosnmp.SnmpPDU) error {
				if !strings.HasPrefix(pdu.Name, columnOID) {
					return nil
				}
				idx := strings.TrimPrefix(pdu.Name, columnOID)
				idx = strings.TrimPrefix(idx, ".")
				if idx != "" {
					result[idx] = pdu
				}
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("SNMP GETBULK walk %s (retry): %w", columnOID, err)
			}
		} else {
			return nil, fmt.Errorf("SNMP GETBULK walk %s: %w", columnOID, err)
		}
	} else if c.autoReduce && c.maxReps < c.maxRepsCeiling {
		// Success — ramp up
		newReps := c.maxReps * 2
		if newReps > c.maxRepsCeiling {
			newReps = c.maxRepsCeiling
		}
		c.maxReps = newReps
		c.snmp.MaxRepetitions = c.maxReps
	}

	return result, nil
}

func isTooBig(err error) bool {
	return strings.Contains(err.Error(), "tooBig") || strings.Contains(err.Error(), "TooBig")
}

// Target returns the device target address.
func (c *Client) Target() string {
	return c.snmp.Target
}
