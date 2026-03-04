package discovery

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/oddly/snmppoller/internal/config"
	snmplib "github.com/oddly/snmppoller/internal/snmp"
)

const (
	oidSysObjectID = ".1.3.6.1.2.1.1.2.0"
	defaultPort    = 161
	probeTimeout   = 2 * time.Second
	maxConcurrent  = 64
)

// Device represents a discovered SNMP-capable device.
type Device struct {
	Target    string
	Port      uint16
	Community string
	Version   gosnmp.SnmpVersion
	SysOID    string
	V3Params  *snmplib.V3Params
}

// Scanner discovers SNMP devices on configured networks.
type Scanner struct {
	logger *zap.Logger
}

func NewScanner(logger *zap.Logger) *Scanner {
	return &Scanner{logger: logger}
}

// ScanNetworks probes all IPs in the given CIDR ranges and returns
// responsive SNMP devices.
func (s *Scanner) ScanNetworks(networks []config.NetworkConfig) []Device {
	var all []Device
	for _, nw := range networks {
		devices := s.scanCIDR(nw)
		all = append(all, devices...)
	}
	return all
}

func (s *Scanner) scanCIDR(nw config.NetworkConfig) []Device {
	ips, err := expandCIDR(nw.CIDR)
	if err != nil {
		s.logger.Error("invalid CIDR", zap.String("cidr", nw.CIDR), zap.Error(err))
		return nil
	}

	version := gosnmp.Version2c
	switch nw.Version {
	case "v1":
		version = gosnmp.Version1
	case "v3":
		version = gosnmp.Version3
	}
	community := nw.Community
	if community == "" && version != gosnmp.Version3 {
		community = "public"
	}

	var v3 *snmplib.V3Params
	if version == gosnmp.Version3 {
		v3 = &snmplib.V3Params{
			SecurityLevel: nw.SecurityLevel,
			User:          nw.User,
			AuthProtocol:  nw.AuthProtocol,
			AuthPassword:  nw.AuthPassword,
			PrivProtocol:  nw.PrivProtocol,
			PrivPassword:  nw.PrivPassword,
		}
	}

	s.logger.Info("scanning network",
		zap.String("cidr", nw.CIDR),
		zap.Int("hosts", len(ips)),
	)

	var (
		mu      sync.Mutex
		devices []Device
		wg      sync.WaitGroup
		sem     = make(chan struct{}, maxConcurrent)
	)

	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(target string) {
			defer wg.Done()
			defer func() { <-sem }()

			dev, ok := s.probe(target, community, version, v3)
			if ok {
				dev.V3Params = v3
				mu.Lock()
				devices = append(devices, dev)
				mu.Unlock()
			}
		}(ip)
	}

	wg.Wait()

	s.logger.Info("network scan complete",
		zap.String("cidr", nw.CIDR),
		zap.Int("discovered", len(devices)),
	)

	return devices
}

func (s *Scanner) probe(target, community string, version gosnmp.SnmpVersion, v3 *snmplib.V3Params) (Device, bool) {
	g := &gosnmp.GoSNMP{
		Target:    target,
		Port:      defaultPort,
		Community: community,
		Version:   version,
		Timeout:   probeTimeout,
		Retries:   0,
	}

	if version == gosnmp.Version3 && v3 != nil {
		g.SecurityModel = gosnmp.UserSecurityModel
		g.MsgFlags = snmplib.ParseSecurityLevel(v3.SecurityLevel)
		g.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 v3.User,
			AuthenticationProtocol:   snmplib.ParseAuthProtocol(v3.AuthProtocol),
			AuthenticationPassphrase: v3.AuthPassword,
			PrivacyProtocol:          snmplib.ParsePrivProtocol(v3.PrivProtocol),
			PrivacyPassphrase:        v3.PrivPassword,
		}
	}

	if err := g.Connect(); err != nil {
		return Device{}, false
	}
	defer g.Conn.Close()

	pkt, err := g.Get([]string{oidSysObjectID})
	if err != nil {
		return Device{}, false
	}
	if len(pkt.Variables) == 0 || pkt.Variables[0].Value == nil {
		return Device{}, false
	}

	sysOID := fmt.Sprintf("%v", pkt.Variables[0].Value)

	s.logger.Info("discovered device",
		zap.String("target", target),
		zap.String("sysObjectID", sysOID),
	)

	return Device{
		Target:    target,
		Port:      defaultPort,
		Community: community,
		Version:   version,
		SysOID:    sysOID,
	}, true
}

// expandCIDR returns all usable host IPs in a CIDR range (excludes network and broadcast for IPv4).
func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("parsing CIDR %q: %w", cidr, err)
	}

	var ips []string
	for addr := cloneIP(ip.Mask(ipnet.Mask)); ipnet.Contains(addr); incIP(addr) {
		ips = append(ips, addr.String())
	}

	// For IPv4, strip network and broadcast addresses
	if len(ips) > 2 && ip.To4() != nil {
		ips = ips[1 : len(ips)-1]
	}

	return ips, nil
}

func cloneIP(ip net.IP) net.IP {
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
