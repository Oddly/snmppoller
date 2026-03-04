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
	maxReps        uint32
	maxRepsCeiling uint32
	autoReduce     bool

	walkTimeout time.Duration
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
	WalkTimeout    time.Duration
	V3             *V3Params
}

func NewClient(cfg ClientConfig, logger *zap.Logger) *Client {
	maxReps := cfg.MaxRepetitions
	if maxReps == 0 {
		maxReps = 25
	}

	walkTimeout := cfg.WalkTimeout
	if walkTimeout == 0 {
		walkTimeout = 30 * time.Second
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

	// SNMPv3 USM setup
	if cfg.Version == gosnmp.Version3 && cfg.V3 != nil {
		s.SecurityModel = gosnmp.UserSecurityModel
		s.MsgFlags = ParseSecurityLevel(cfg.V3.SecurityLevel)
		s.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 cfg.V3.User,
			AuthenticationProtocol:   ParseAuthProtocol(cfg.V3.AuthProtocol),
			AuthenticationPassphrase: cfg.V3.AuthPassword,
			PrivacyProtocol:          ParsePrivProtocol(cfg.V3.PrivProtocol),
			PrivacyPassphrase:        cfg.V3.PrivPassword,
		}
	}

	return &Client{
		snmp:           s,
		logger:         logger,
		maxReps:        maxReps,
		maxRepsCeiling: maxReps,
		autoReduce:     cfg.AutoReduce,
		walkTimeout:    walkTimeout,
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
// Returns a map of index suffix → PDU. Enforces the configured walk timeout.
func (c *Client) WalkColumn(columnOID string) (map[string]gosnmp.SnmpPDU, error) {
	type walkResult struct {
		data map[string]gosnmp.SnmpPDU
		err  error
	}
	ch := make(chan walkResult, 1)
	go func() {
		data, err := c.walkColumnInternal(columnOID)
		ch <- walkResult{data, err}
	}()

	select {
	case res := <-ch:
		return res.data, res.err
	case <-time.After(c.walkTimeout):
		return nil, fmt.Errorf("SNMP walk %s: timed out after %s", columnOID, c.walkTimeout)
	}
}

func (c *Client) walkColumnInternal(columnOID string) (map[string]gosnmp.SnmpPDU, error) {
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

// V3Params holds SNMPv3 USM authentication parameters.
type V3Params struct {
	SecurityLevel string // "noAuthNoPriv", "authNoPriv", "authPriv"
	User          string
	AuthProtocol  string // "MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"
	AuthPassword  string
	PrivProtocol  string // "DES", "AES", "AES192", "AES256", "AES192C", "AES256C"
	PrivPassword  string
}

// ParseSecurityLevel maps a config string to gosnmp message flags.
func ParseSecurityLevel(level string) gosnmp.SnmpV3MsgFlags {
	switch strings.ToLower(level) {
	case "authpriv":
		return gosnmp.AuthPriv
	case "authnopriv":
		return gosnmp.AuthNoPriv
	default:
		return gosnmp.NoAuthNoPriv
	}
}

// ParseAuthProtocol maps a config string to a gosnmp auth protocol.
func ParseAuthProtocol(proto string) gosnmp.SnmpV3AuthProtocol {
	switch strings.ToUpper(proto) {
	case "MD5":
		return gosnmp.MD5
	case "SHA":
		return gosnmp.SHA
	case "SHA224":
		return gosnmp.SHA224
	case "SHA256":
		return gosnmp.SHA256
	case "SHA384":
		return gosnmp.SHA384
	case "SHA512":
		return gosnmp.SHA512
	default:
		return gosnmp.NoAuth
	}
}

// ParsePrivProtocol maps a config string to a gosnmp privacy protocol.
func ParsePrivProtocol(proto string) gosnmp.SnmpV3PrivProtocol {
	switch strings.ToUpper(proto) {
	case "DES":
		return gosnmp.DES
	case "AES":
		return gosnmp.AES
	case "AES192":
		return gosnmp.AES192
	case "AES256":
		return gosnmp.AES256
	case "AES192C":
		return gosnmp.AES192C
	case "AES256C":
		return gosnmp.AES256C
	default:
		return gosnmp.NoPriv
	}
}
