package main

import (
	"context"
	"flag"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gosnmp/gosnmp"
	"go.uber.org/zap"

	"github.com/oddly/snmppoller/internal/config"
	"github.com/oddly/snmppoller/internal/discovery"
	"github.com/oddly/snmppoller/internal/emit"
	"github.com/oddly/snmppoller/internal/metrics"
	"github.com/oddly/snmppoller/internal/poller"
	"github.com/oddly/snmppoller/internal/profile"
	"github.com/oddly/snmppoller/internal/snmp"
)

// pollerEntry tracks a running device poller and its cancel function.
type pollerEntry struct {
	cancel context.CancelFunc
}

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	flag.Parse()

	logger, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create logger: %v\n", err)
		os.Exit(1)
	}
	defer logger.Sync()

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatal("loading config", zap.Error(err))
	}
	logger.Info("config loaded",
		zap.String("otlp_endpoint", cfg.OTLP.Endpoint),
		zap.Duration("collection_interval", cfg.CollectionInterval),
	)

	legacyMatcher, ddMatcher := loadProfiles(cfg, logger)

	emitter, err := emit.NewEmitter(cfg.OTLP.Endpoint, cfg.OTLP.Insecure, &cfg.OTLP.TLS, cfg.OTLP.MaxRetries, cfg.OTLP.RetryInitialDelay, logger)
	if err != nil {
		logger.Fatal("creating OTLP emitter", zap.Error(err))
	}
	defer emitter.Close()

	// Poller tracking: target IP → entry. Protected by mu.
	var mu sync.Mutex
	pollers := make(map[string]*pollerEntry)
	var wg sync.WaitGroup

	// Start metrics HTTP server
	if cfg.Metrics.Enabled {
		deviceCount := func() int {
			mu.Lock()
			defer mu.Unlock()
			return len(pollers)
		}
		srv := metrics.NewServer(cfg.Metrics.Listen, deviceCount, logger)
		if err := srv.Start(); err != nil {
			logger.Fatal("starting metrics server", zap.Error(err))
		}
		defer srv.Shutdown(context.Background())
	}

	// Root context for pollers — cancelled on SIGINT/SIGTERM.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// startTrackedPoller launches a poller for target and tracks it in the map.
	startTrackedPoller := func(target string, port uint16, community string, version gosnmp.SnmpVersion, v3 *snmp.V3Params) {
		mu.Lock()
		if _, exists := pollers[target]; exists {
			mu.Unlock()
			return
		}
		pctx, pcancel := context.WithCancel(ctx)
		pollers[target] = &pollerEntry{cancel: pcancel}
		mu.Unlock()

		metrics.Devices.WithLabelValues("reachable").Inc()

		startPoller(target, port, community, version, v3, cfg, legacyMatcher, ddMatcher, emitter, logger, &wg, pctx)
	}

	// Initial discovery
	scanner := discovery.NewScanner(logger)
	if len(cfg.Discovery.Networks) > 0 {
		discovered := scanner.ScanNetworks(cfg.Discovery.Networks)
		for _, dev := range discovered {
			startTrackedPoller(dev.Target, dev.Port, dev.Community, dev.Version, dev.V3Params)
		}
	}

	for _, dev := range cfg.Discovery.Devices {
		target, port, err := parseEndpoint(dev.Endpoint)
		if err != nil {
			logger.Error("invalid device endpoint", zap.String("endpoint", dev.Endpoint), zap.Error(err))
			continue
		}
		version, v3 := parseDeviceVersion(dev)
		startTrackedPoller(target, port, dev.Community, version, v3)
	}

	if len(pollers) == 0 {
		logger.Warn("no devices or networks configured")
	}

	// Re-discovery goroutine
	if len(cfg.Discovery.Networks) > 0 && cfg.Discovery.DiscoveryInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rediscoveryLoop(ctx, cfg, scanner, &mu, pollers, startTrackedPoller, logger)
		}()
	}

	// SIGHUP handler for config hot-reload
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for range sighup {
			logger.Info("received SIGHUP, reloading config")
			newCfg, err := config.Load(*configPath)
			if err != nil {
				logger.Error("failed to reload config", zap.Error(err))
				continue
			}

			mu.Lock()
			// Find new devices to add
			newTargets := collectTargets(newCfg, scanner, logger)
			var toStop []string
			for target := range pollers {
				if _, ok := newTargets[target]; !ok {
					toStop = append(toStop, target)
				}
			}
			// Stop removed devices
			for _, target := range toStop {
				if entry, ok := pollers[target]; ok {
					entry.cancel()
					delete(pollers, target)
					metrics.Devices.WithLabelValues("reachable").Dec()
					logger.Info("stopped removed device", zap.String("target", target))
				}
			}
			mu.Unlock()

			// Start new devices
			for target, dt := range newTargets {
				startTrackedPoller(target, dt.port, dt.community, dt.version, dt.v3)
			}

			// Update config pointer for future pollers
			cfg = newCfg
			logger.Info("config reloaded",
				zap.Int("stopped", len(toStop)),
				zap.Int("total_devices", func() int { mu.Lock(); defer mu.Unlock(); return len(pollers) }()),
			)
		}
	}()

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	logger.Info("shutting down...")

	cancel()
	wg.Wait()
	logger.Info("all pollers stopped, exiting")
}

// deviceTarget holds parsed device connection info for the SIGHUP diff.
type deviceTarget struct {
	port      uint16
	community string
	version   gosnmp.SnmpVersion
	v3        *snmp.V3Params
}

// collectTargets builds a target map from the config (both networks and static devices).
func collectTargets(cfg *config.Config, scanner *discovery.Scanner, logger *zap.Logger) map[string]deviceTarget {
	targets := make(map[string]deviceTarget)

	if len(cfg.Discovery.Networks) > 0 {
		discovered := scanner.ScanNetworks(cfg.Discovery.Networks)
		for _, dev := range discovered {
			targets[dev.Target] = deviceTarget{
				port: dev.Port, community: dev.Community, version: dev.Version, v3: dev.V3Params,
			}
		}
	}

	for _, dev := range cfg.Discovery.Devices {
		target, port, err := parseEndpoint(dev.Endpoint)
		if err != nil {
			logger.Error("invalid device endpoint", zap.String("endpoint", dev.Endpoint), zap.Error(err))
			continue
		}
		version, v3 := parseDeviceVersion(dev)
		targets[target] = deviceTarget{port: port, community: dev.Community, version: version, v3: v3}
	}

	return targets
}

func rediscoveryLoop(
	ctx context.Context, cfg *config.Config, scanner *discovery.Scanner,
	mu *sync.Mutex, pollers map[string]*pollerEntry,
	startTracked func(string, uint16, string, gosnmp.SnmpVersion, *snmp.V3Params),
	logger *zap.Logger,
) {
	ticker := time.NewTicker(cfg.Discovery.DiscoveryInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			discovered := scanner.ScanNetworks(cfg.Discovery.Networks)
			newSet := make(map[string]bool, len(discovered))
			for _, dev := range discovered {
				newSet[dev.Target] = true
				startTracked(dev.Target, dev.Port, dev.Community, dev.Version, dev.V3Params)
			}

			// Stop pollers for devices that disappeared from discovery.
			mu.Lock()
			for target, entry := range pollers {
				if !newSet[target] {
					entry.cancel()
					delete(pollers, target)
					metrics.Devices.WithLabelValues("reachable").Dec()
					logger.Info("device disappeared from discovery", zap.String("target", target))
				}
			}
			mu.Unlock()

			logger.Info("re-discovery complete", zap.Int("found", len(discovered)))
		}
	}
}

func parseDeviceVersion(dev config.DeviceConfig) (gosnmp.SnmpVersion, *snmp.V3Params) {
	version := gosnmp.Version2c
	switch dev.Version {
	case "v1":
		version = gosnmp.Version1
	case "v3":
		version = gosnmp.Version3
	}

	var v3 *snmp.V3Params
	if version == gosnmp.Version3 {
		v3 = &snmp.V3Params{
			SecurityLevel: dev.SecurityLevel,
			User:          dev.User,
			AuthProtocol:  dev.AuthProtocol,
			AuthPassword:  dev.AuthPassword,
			PrivProtocol:  dev.PrivProtocol,
			PrivPassword:  dev.PrivPassword,
		}
	}
	return version, v3
}

func loadProfiles(cfg *config.Config, logger *zap.Logger) (*profile.Matcher, *profile.DDMatcher) {
	var legacyMatcher *profile.Matcher
	var ddMatcher *profile.DDMatcher

	if cfg.ProfilesDir != "" {
		if isDatadogProfileDir(cfg.ProfilesDir) {
			ddStore, err := profile.LoadDDProfiles(cfg.ProfilesDir)
			if err != nil {
				logger.Fatal("loading Datadog profiles", zap.String("dir", cfg.ProfilesDir), zap.Error(err))
			}
			ddMatcher = profile.NewDDMatcher(ddStore)
			logger.Info("Datadog profiles loaded", zap.Int("profiles", len(ddStore.Profiles())))
		} else {
			profiles, err := profile.LoadDir(cfg.ProfilesDir)
			if err != nil {
				logger.Warn("could not load profiles dir, using built-in defaults",
					zap.String("dir", cfg.ProfilesDir), zap.Error(err))
			}
			legacyMatcher = profile.NewMatcher(profiles)
		}
	}

	if legacyMatcher == nil {
		legacyMatcher = profile.NewMatcher(nil)
	}
	logger.Info("profiles ready")
	return legacyMatcher, ddMatcher
}

func startPoller(
	target string, port uint16, community string, version gosnmp.SnmpVersion,
	v3 *snmp.V3Params,
	cfg *config.Config, legacyMatcher *profile.Matcher, ddMatcher *profile.DDMatcher,
	emitter *emit.Emitter, logger *zap.Logger, wg *sync.WaitGroup, ctx context.Context,
) {
	client := snmp.NewClient(snmp.ClientConfig{
		Target:         target,
		Port:           port,
		Community:      community,
		Version:        version,
		Timeout:        cfg.Timeout,
		Retries:        cfg.Retries,
		MaxRepetitions: uint32(cfg.SNMP.GetBulk.MaxRepetitions),
		AutoReduce:     cfg.SNMP.GetBulk.AutoReduceOnTooBig,
		WalkTimeout:    cfg.SNMP.GetBulk.WalkTimeout,
		V3:             v3,
	}, logger)

	if err := client.Connect(); err != nil {
		logger.Error("connecting to device", zap.String("target", target), zap.Error(err))
		return
	}

	sysOID := discoverSysObjectID(client, logger)
	prof := legacyMatcher.Match(sysOID)
	dp := poller.NewDevicePoller(client, prof, emitter, cfg, logger)

	if ddMatcher != nil {
		ddprof := ddMatcher.Match(sysOID)
		if ddprof != nil {
			dp.SetDDProfile(ddprof)
			logger.Info("matched Datadog profile",
				zap.String("target", target),
				zap.String("filename", ddprof.Filename))
		}
	}

	if cfg.SNMP.Polling.Stagger {
		dp.StaggerDelay = computeStagger(target, cfg.CollectionInterval)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		dp.Run(ctx)
		client.Close()
	}()

	logger.Info("started device poller",
		zap.String("target", target),
		zap.Uint16("port", port),
		zap.String("profile", profileName(prof)),
	)
}

func computeStagger(target string, interval time.Duration) time.Duration {
	h := fnv.New32a()
	h.Write([]byte(target))
	return time.Duration(h.Sum32()%uint32(interval.Milliseconds())) * time.Millisecond
}

func parseEndpoint(endpoint string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err == nil {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return "", 0, fmt.Errorf("invalid port in %q: %w", endpoint, err)
		}
		return host, uint16(p), nil
	}
	return endpoint, 161, nil
}

func discoverSysObjectID(client *snmp.Client, logger *zap.Logger) string {
	pkt, err := client.Get([]string{".1.3.6.1.2.1.1.2.0"})
	if err != nil {
		logger.Warn("could not GET sysObjectID", zap.Error(err))
		return ".1.3."
	}
	if len(pkt.Variables) == 0 {
		return ".1.3."
	}
	sysOID := fmt.Sprintf("%v", pkt.Variables[0].Value)
	logger.Info("discovered sysObjectID", zap.String("sysObjectID", sysOID))
	return sysOID
}

func profileName(p *profile.Profile) string {
	if p == nil {
		return "<none>"
	}
	return p.Name
}

func isDatadogProfileDir(dir string) bool {
	_, err := os.Stat(dir + "/_base.yaml")
	return err == nil
}
