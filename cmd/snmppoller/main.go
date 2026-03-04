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
	"github.com/oddly/snmppoller/internal/poller"
	"github.com/oddly/snmppoller/internal/profile"
	"github.com/oddly/snmppoller/internal/snmp"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	flag.Parse()

	// Setup logger
	logger, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create logger: %v\n", err)
		os.Exit(1)
	}
	defer logger.Sync()

	// Load config
	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Fatal("loading config", zap.Error(err))
	}
	logger.Info("config loaded",
		zap.String("otlp_endpoint", cfg.OTLP.Endpoint),
		zap.Duration("collection_interval", cfg.CollectionInterval),
	)

	// Load profiles. Try Datadog format first (indicated by _base.yaml presence),
	// fall back to legacy format.
	var legacyMatcher *profile.Matcher
	var ddStore *profile.DDProfileStore
	var ddMatcher *profile.DDMatcher

	if cfg.ProfilesDir != "" {
		if isDatadogProfileDir(cfg.ProfilesDir) {
			ddStore, err = profile.LoadDDProfiles(cfg.ProfilesDir)
			if err != nil {
				logger.Fatal("loading Datadog profiles", zap.String("dir", cfg.ProfilesDir), zap.Error(err))
			}
			ddMatcher = profile.NewDDMatcher(ddStore)
			logger.Info("Datadog profiles loaded", zap.Int("profiles", len(ddStore.Profiles())))
		} else {
			var profiles []*profile.Profile
			profiles, err = profile.LoadDir(cfg.ProfilesDir)
			if err != nil {
				logger.Warn("could not load profiles dir, using built-in defaults",
					zap.String("dir", cfg.ProfilesDir), zap.Error(err))
			}
			legacyMatcher = profile.NewMatcher(profiles)
		}
	}

	// Ensure legacy matcher exists as fallback
	if legacyMatcher == nil {
		legacyMatcher = profile.NewMatcher(nil)
	}
	logger.Info("profiles ready")

	// Create OTLP emitter
	emitter, err := emit.NewEmitter(cfg.OTLP.Endpoint, cfg.OTLP.Insecure, cfg.OTLP.MaxRetries, cfg.OTLP.RetryInitialDelay, logger)
	if err != nil {
		logger.Fatal("creating OTLP emitter", zap.Error(err))
	}
	defer emitter.Close()

	// Setup signal handling
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var wg sync.WaitGroup

	// Discover devices from configured networks
	if len(cfg.Discovery.Networks) > 0 {
		scanner := discovery.NewScanner(logger)
		discovered := scanner.ScanNetworks(cfg.Discovery.Networks)

		for _, dev := range discovered {
			startPoller(dev.Target, dev.Port, dev.Community, dev.Version, dev.V3Params, cfg, legacyMatcher, ddMatcher, emitter, logger, &wg, ctx)
		}
	}

	// Launch pollers for statically configured devices
	for _, dev := range cfg.Discovery.Devices {
		target, port, err := parseEndpoint(dev.Endpoint)
		if err != nil {
			logger.Error("invalid device endpoint", zap.String("endpoint", dev.Endpoint), zap.Error(err))
			continue
		}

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

		startPoller(target, port, dev.Community, version, v3, cfg, legacyMatcher, ddMatcher, emitter, logger, &wg, ctx)
	}

	if len(cfg.Discovery.Networks) == 0 && len(cfg.Discovery.Devices) == 0 {
		logger.Warn("no devices or networks configured")
	}

	// Wait for signal
	<-ctx.Done()
	logger.Info("shutting down...")

	// Wait for all pollers to finish
	wg.Wait()
	logger.Info("all pollers stopped, exiting")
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

	// If Datadog profiles are loaded, attach the best-matching DD profile.
	if ddMatcher != nil {
		ddprof := ddMatcher.Match(sysOID)
		if ddprof != nil {
			dp.SetDDProfile(ddprof)
			logger.Info("matched Datadog profile",
				zap.String("target", target),
				zap.String("filename", ddprof.Filename))
		}
	}

	// Compute stagger delay to spread polls across the interval.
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

// isDatadogProfileDir checks if a directory contains Datadog-format profiles
// by looking for the _base.yaml file that all Datadog profiles extend.
func isDatadogProfileDir(dir string) bool {
	_, err := os.Stat(dir + "/_base.yaml")
	return err == nil
}
