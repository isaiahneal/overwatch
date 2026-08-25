package command

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/isaiahneal/overwatch/internal/adapters"
	"github.com/isaiahneal/overwatch/internal/capture"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/flows"
	"github.com/isaiahneal/overwatch/internal/hostintel"
	clientpackage "github.com/isaiahneal/overwatch/internal/sensor"
	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func runSensorCommand(parent context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	if len(args) == 0 {
		return usageError(environment, "usage: overwatch sensor <status|inspect-host|run>")
	}
	switch args[0] {
	case "status":
		capability := capture.Capabilities()
		interfaceDiagnostic := capture.DiagnoseInterface(cfg.Capture.Interface)
		coverage := configuredSensorCoverage(cfg, capability)
		sensorSpool, err := spool.Open(cfg.Sensor.SpoolDirectory, cfg.Sensor.SpoolMaxBytes)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		stats, err := sensorSpool.Stats()
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		result := map[string]any{
			"sensor_id":            cfg.Sensor.ID,
			"capability":           capability,
			"interface_diagnostic": interfaceDiagnostic,
			"coverage_mode":        coverage.CoverageMode,
			"expected_visibility":  coverage.ExpectedVisibility,
			"blind_spots":          coverage.BlindSpots,
			"capabilities":         coverage.Capabilities,
			"spool":                stats,
			"host_intelligence":    map[string]any{"enabled": cfg.HostIntelligence.Enabled, "interval": cfg.HostIntelligence.Interval.Value().String(), "max_processes": cfg.HostIntelligence.MaxProcesses, "max_files": cfg.HostIntelligence.MaxFiles},
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, result)
		} else {
			fmt.Fprintf(environment.Stdout, "Sensor: %s\nCoverage: %s\nCapabilities: %v\n\nExpected visibility:\n", cfg.Sensor.ID, coverageModeLabel(coverage.CoverageMode), coverage.Capabilities)
			for _, item := range coverage.ExpectedVisibility {
				fmt.Fprintf(environment.Stdout, "- %s\n", item)
			}
			fmt.Fprintln(environment.Stdout, "\nNot reliably visible:")
			for _, item := range coverage.BlindSpots {
				fmt.Fprintf(environment.Stdout, "- %s\n", item)
			}
			fmt.Fprintf(environment.Stdout, "\nBackend: %s\nLive capture: %v (%s)\nInterfaces: %v\nConfigured interface: %s (%s)\nHost intelligence: %v (%s interval)\nSpool: %d events, %d/%d bytes, %d quarantined, %d rejected\nDiagnostic: %s\n", capability.Backend, capability.Available, capability.PermissionState, capability.Interfaces, interfaceDiagnostic.Interface, interfaceDiagnostic.PermissionState, cfg.HostIntelligence.Enabled, cfg.HostIntelligence.Interval.Value(), stats.Events, stats.Bytes, stats.MaxBytes, stats.Quarantined, stats.Overflows, capability.Diagnostic)
		}
		return ExitOK
	case "inspect-host":
		snapshot, err := hostintel.Inspect(parent, hostOptions(cfg))
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		events := hostintel.Events(cfg.Sensor.ID, snapshot, nil)
		if jsonOutput {
			writePrettyJSON(environment.Stdout, map[string]any{"snapshot": snapshot, "events": events})
		} else {
			fmt.Fprintf(environment.Stdout, "Maxine host inspection: %d processes, %d files, %d memory regions, %d behavior signals.\n", len(snapshot.Processes), len(snapshot.Files), snapshot.MemoryRegions, len(events)-1)
			if snapshot.PartialReason != "" {
				fmt.Fprintf(environment.Stdout, "Partial coverage: %s\n", snapshot.PartialReason)
			}
		}
		return ExitOK
	case "run":
		return runSensor(parent, environment, cfg, args[1:], jsonOutput)
	default:
		return usageError(environment, "usage: overwatch sensor <status|inspect-host|run>")
	}
}

func runSensor(parent context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) (exitCode int) {
	flags := flag.NewFlagSet("sensor run", flag.ContinueOnError)
	flags.SetOutput(environment.Stderr)
	pcapPath := flags.String("pcap", "", "replay a PCAP file instead of live capture")
	zeekPath := flags.String("zeek", "", "ingest a Zeek JSON conn.log fixture or export")
	suricataPath := flags.String("suricata", "", "ingest a Suricata EVE JSON flow fixture or export")
	suricataFollowPath := flags.String("suricata-follow", "", "continuously follow a rotating Suricata EVE JSON file")
	interfaceName := flags.String("interface", cfg.Capture.Interface, "capture interface")
	hostOnly := flags.Bool("host-only", false, "run host intelligence without packet capture")
	noHostMonitor := flags.Bool("no-host-monitor", false, "disable host intelligence for this sensor run")
	if err := flags.Parse(args); err != nil {
		return ExitUsage
	}
	inputKind := ""
	selectedInputs := 0
	for _, input := range []struct {
		kind  string
		value string
	}{{"pcap", *pcapPath}, {"zeek", *zeekPath}, {"suricata", *suricataPath}, {"suricata-follow", *suricataFollowPath}, {"live", *interfaceName}} {
		if input.value != "" {
			inputKind = input.kind
			selectedInputs++
		}
	}
	if *hostOnly {
		if selectedInputs != 0 {
			return usageError(environment, "sensor run --host-only cannot be combined with network inputs")
		}
		if *noHostMonitor || !cfg.HostIntelligence.Enabled {
			return usageError(environment, "host intelligence is disabled")
		}
		inputKind = "host-only"
	} else if selectedInputs != 1 {
		return usageError(environment, "sensor run requires exactly one of --pcap, --zeek, --suricata, --suricata-follow, or --interface")
	}
	if inputKind == "zeek" && !cfg.Adapters.Zeek.Enabled {
		return usageError(environment, "Zeek adapter is disabled by configuration")
	}
	if (inputKind == "suricata" || inputKind == "suricata-follow") && !cfg.Adapters.Suricata.Enabled {
		return usageError(environment, "Suricata adapter is disabled by configuration")
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	sensorSpool, err := spool.Open(cfg.Sensor.SpoolDirectory, cfg.Sensor.SpoolMaxBytes)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	httpClient, err := controlPlaneHTTPClient(cfg, 15*time.Second)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	client := clientpackage.Client{BaseURL: cfg.Sensor.ControlPlaneURL, Token: os.Getenv("OVERWATCH_SENSOR_TOKEN"), HTTP: httpClient}
	runtimeMetrics := newSensorRuntimeMetrics(time.Now().UTC(), cfg.Sensor.QueueCapacity)
	replayLimit := boundedSensorReplayLimit(cfg.Sensor.QueueCapacity)
	replayed, replayErr := sensorSpool.ReplayLimit(ctx, replayLimit, func(ctx context.Context, event contracts.Event) error {
		if err := client.SendWithRetry(ctx, event, 2); err != nil {
			return err
		}
		runtimeMetrics.MarkDelivered(event, time.Now().UTC())
		return nil
	})
	if replayErr != nil {
		fmt.Fprintf(environment.Stderr, "control plane still unavailable after bounded replay retry; %d older events replayed and remaining events stay durable: %v\n", replayed, replayErr)
	}
	durableDelivery := durableSensorDelivery{
		ctx:         ctx,
		spool:       sensorSpool,
		replayLimit: replayLimit,
		metrics:     runtimeMetrics,
		send: func(ctx context.Context, event contracts.Event) error {
			return client.SendWithRetry(ctx, event, 2)
		},
		report: func(err error) { fmt.Fprintln(environment.Stderr, err) },
	}
	deliveryQueue := newSensorDeliveryQueue(cfg.Sensor.QueueCapacity, runtimeMetrics, durableDelivery.Deliver)
	defer func() {
		if err := deliveryQueue.Close(); err != nil {
			fmt.Fprintln(environment.Stderr, err)
			exitCode = ExitUnavailable
		}
	}()
	deliver := func(event contracts.Event) error {
		if err := events.Validate(event, time.Now().UTC()); err != nil {
			return fmt.Errorf("sensor produced invalid event: %w", err)
		}
		return deliveryQueue.Enqueue(event)
	}
	emit := func(event contracts.Event) error {
		runtimeMetrics.Observe(event)
		return deliver(event)
	}

	var aggregator *flows.Aggregator
	if inputKind == "pcap" || inputKind == "live" {
		aggregator, err = flows.New(cfg.Sensor.QueueCapacity, 30*time.Second, 5*time.Minute)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUsage
		}
	}
	captureCapability := capture.Capabilities()
	hostMonitorEnabled := cfg.HostIntelligence.Enabled && !*noHostMonitor && (inputKind == "live" || inputKind == "host-only")
	coverageMode := effectiveCoverageMode(cfg.Sensor.CoverageMode, inputKind)
	runtimeCapabilities := runtimeSensorCapabilities(cfg, captureCapability, inputKind, hostMonitorEnabled)
	healthEmitter := func(observedAt time.Time, state string) error {
		// Wall-clock expiry is valid only for live capture. Replay aggregation is
		// driven by capture timestamps in Add and finalized by FlushAll, keeping
		// historical PCAP output deterministic regardless of replay speed.
		if aggregator != nil && inputKind == "live" {
			for _, aggregateEvent := range aggregator.FlushExpired(observedAt) {
				if err := deliver(aggregateEvent); err != nil {
					return err
				}
			}
		}
		if state != "running" {
			if err := deliveryQueue.Wait(); err != nil {
				return err
			}
		}
		spoolStats, err := sensorSpool.Stats()
		if err != nil {
			return err
		}
		flowStats := flows.Stats{}
		if aggregator != nil {
			flowStats = aggregator.Stats()
		}
		health := runtimeMetrics.Health(observedAt, state, coverageMode, runtimeCapabilities, flowStats, spoolStats)
		return deliver(sensorHealthEvent(cfg.Sensor.ID, observedAt, health))
	}
	reporter := startSensorHealthReporter(ctx, sensorHealthInterval, healthEmitter, func(err error) { fmt.Fprintln(environment.Stderr, err) })
	finalState := "unavailable"
	defer func() {
		if err := reporter.Close(finalState); err != nil {
			fmt.Fprintln(environment.Stderr, "emit final sensor health:", err)
		}
	}()
	if *hostOnly {
		if err := watchHost(ctx, cfg, emit, func(err error) { fmt.Fprintln(environment.Stderr, err) }); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		finalState = "stopped"
		fmt.Fprintln(environment.Stdout, "Host intelligence stopped cleanly; pending events remain in the durable spool.")
		return ExitOK
	}
	aggregate := func(event contracts.Event) error {
		runtimeMetrics.Observe(event)
		if event.Transport != "tcp" && event.Transport != "udp" {
			return deliver(event)
		}
		flushed, addErr := aggregator.Add(event)
		for _, aggregateEvent := range flushed {
			if err := deliver(aggregateEvent); err != nil {
				return err
			}
		}
		return addErr
	}
	flush := func() error {
		if aggregator == nil {
			return nil
		}
		for _, aggregateEvent := range aggregator.FlushAll() {
			if err := deliver(aggregateEvent); err != nil {
				return err
			}
		}
		return nil
	}
	decodeOptions := capture.DecodeOptions{SensorID: cfg.Sensor.ID, Interface: *interfaceName, IncludeDNS: true, RedactDomains: cfg.Privacy.RedactDomains}
	if *pcapPath != "" {
		stats, err := capture.ReplayPCAP(*pcapPath, decodeOptions, aggregate)
		runtimeMetrics.ApplyPCAPStats(stats)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		if err := flush(); err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, stats)
		} else {
			fmt.Fprintf(environment.Stdout, "PCAP replay complete: %d packets, %d normalized events, %d parse errors, %d bytes.\n", stats.Packets, stats.Events, stats.ParseErrors, stats.Bytes)
		}
		finalState = "stopped"
		return ExitOK
	}
	if *zeekPath != "" {
		stats, err := replayAdapter(*zeekPath, "zeek", func(raw []byte) (contracts.Event, error) {
			return adapters.ParseZeekConnection(raw, adapters.Options{SensorID: cfg.Sensor.ID})
		}, emit, sensorSpool.QuarantineAdapter)
		if stats.Malformed > 0 {
			runtimeMetrics.AddDecodeFailures(uint64(stats.Malformed))
		}
		writeAdapterDiagnostics(environment, stats)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, stats)
		} else {
			fmt.Fprintf(environment.Stdout, "Zeek replay complete: %d normalized flow events; %d malformed, %d quarantined.\n", stats.Normalized, stats.Malformed, stats.Quarantined)
		}
		finalState = "stopped"
		return ExitOK
	}
	if *suricataPath != "" {
		stats, err := replayAdapter(*suricataPath, "suricata", func(raw []byte) (contracts.Event, error) {
			return adapters.ParseSuricataEVE(raw, adapters.Options{SensorID: cfg.Sensor.ID})
		}, emit, sensorSpool.QuarantineAdapter)
		if stats.Malformed > 0 {
			runtimeMetrics.AddDecodeFailures(uint64(stats.Malformed))
		}
		writeAdapterDiagnostics(environment, stats)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, stats)
		} else {
			fmt.Fprintf(environment.Stdout, "Suricata replay complete: %d normalized EVE events; %d malformed, %d quarantined.\n", stats.Normalized, stats.Malformed, stats.Quarantined)
		}
		finalState = "stopped"
		return ExitOK
	}
	if *suricataFollowPath != "" {
		stats, followErr := followAdapter(ctx, adapterFollowOptions{
			Path:           *suricataFollowPath,
			Adapter:        "suricata",
			StateDirectory: filepath.Join(cfg.Sensor.SpoolDirectory, "adapter-state"),
			CheckpointKey:  cfg.Sensor.ID,
			Parse: func(raw []byte) (contracts.Event, error) {
				return adapters.ParseSuricataEVE(raw, adapters.Options{SensorID: cfg.Sensor.ID})
			},
			Emit:       emit,
			Quarantine: sensorSpool.QuarantineAdapter,
		})
		if stats.Malformed > 0 {
			runtimeMetrics.AddDecodeFailures(uint64(stats.Malformed))
		}
		writeAdapterDiagnostics(environment, stats)
		if followErr != nil && !errors.Is(followErr, context.Canceled) {
			fmt.Fprintln(environment.Stderr, followErr)
			return ExitUnavailable
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, stats)
		} else {
			fmt.Fprintf(environment.Stdout, "Suricata follower stopped cleanly: %d normalized EVE events; %d malformed, %d quarantined.\n", stats.Normalized, stats.Malformed, stats.Quarantined)
		}
		finalState = "stopped"
		return ExitOK
	}
	backend := capture.NewLiveBackend()
	hostContext, stopHost := context.WithCancel(ctx)
	hostDone := make(chan struct{})
	if hostMonitorEnabled {
		go func() {
			defer close(hostDone)
			if hostErr := watchHost(hostContext, cfg, emit, func(err error) { fmt.Fprintln(environment.Stderr, err) }); hostErr != nil && !errors.Is(hostErr, context.Canceled) {
				fmt.Fprintln(environment.Stderr, "host intelligence:", hostErr)
			}
		}()
	} else {
		close(hostDone)
	}
	err = backend.Capture(ctx, capture.LiveOptions{DecodeOptions: decodeOptions, SnapshotLength: 65535, Promiscuous: cfg.Capture.Promiscuous, ReadTimeout: time.Second, ReportStats: runtimeMetrics.ApplyLiveStats}, aggregate)
	stopHost()
	<-hostDone
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	if err := flush(); err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	finalState = "stopped"
	fmt.Fprintln(environment.Stdout, "Sensor stopped cleanly; pending events remain in the durable spool.")
	return ExitOK
}

func hostOptions(cfg config.Config) hostintel.Options {
	return hostintel.Options{WatchPaths: cfg.HostIntelligence.WatchPaths, MaxProcesses: cfg.HostIntelligence.MaxProcesses, MaxFiles: cfg.HostIntelligence.MaxFiles, HashMaxBytes: cfg.HostIntelligence.HashMaxBytes}
}

func watchHost(ctx context.Context, cfg config.Config, emit func(contracts.Event) error, report func(error)) error {
	interval := cfg.HostIntelligence.Interval.Value()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var previous *hostintel.Snapshot
	for {
		snapshot, err := hostintel.Inspect(ctx, hostOptions(cfg))
		if err != nil {
			report(fmt.Errorf("bounded host inspection failed: %w", err))
			coverage := hostintel.Events(cfg.Sensor.ID, snapshot, nil)[0]
			if emitErr := emit(coverage); emitErr != nil {
				return emitErr
			}
		} else {
			for _, event := range hostintel.Events(cfg.Sensor.ID, snapshot, previous) {
				if err := emit(event); err != nil {
					return err
				}
			}
			previous = &snapshot
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

const (
	maxAdapterReplayRecordBytes = 1 << 20
	maxAdapterDiagnostics       = 16
)

type adapterReplayStats struct {
	Normalized         int      `json:"normalized"`
	Malformed          int      `json:"malformed"`
	Oversized          int      `json:"oversized"`
	Quarantined        int      `json:"quarantined"`
	QuarantineFailures int      `json:"quarantine_failures"`
	Diagnostics        []string `json:"-"`
}

type adapterRecord struct {
	Data      []byte
	Bytes     int
	Digest    string
	Oversized bool
}

func replayAdapter(path, adapter string, parse func([]byte) (contracts.Event, error), emit func(contracts.Event) error, quarantine func(spool.AdapterFailure) error) (adapterReplayStats, error) {
	stats := adapterReplayStats{Diagnostics: []string{}}
	file, err := os.Open(path)
	if err != nil {
		return stats, fmt.Errorf("open adapter input: %w", err)
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64<<10)
	lineNumber := 0
	for {
		record, err := readAdapterRecord(reader, maxAdapterReplayRecordBytes)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return stats, fmt.Errorf("read adapter input: %w", err)
		}
		lineNumber++
		if err := processAdapterRecord(path, adapter, lineNumber, record, parse, emit, quarantine, &stats); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func processAdapterRecord(path, adapter string, lineNumber int, record adapterRecord, parse func([]byte) (contracts.Event, error), emit func(contracts.Event) error, quarantine func(spool.AdapterFailure) error, stats *adapterReplayStats) error {
	if record.Bytes == 0 {
		return nil
	}
	var (
		event    contracts.Event
		parseErr error
	)
	if record.Oversized {
		stats.Oversized++
		parseErr = fmt.Errorf("record exceeds %d-byte limit", maxAdapterReplayRecordBytes)
	} else {
		event, parseErr = parse(record.Data)
	}
	if parseErr != nil {
		diagnostic := boundedAdapterDiagnostic(fmt.Sprintf("%s adapter line %d: %v", adapter, lineNumber, parseErr))
		quarantineAdapterRecordFailure(path, adapter, lineNumber, record, diagnostic, quarantine, stats)
		return nil
	}
	if err := emit(event); err != nil {
		return err
	}
	stats.Normalized++
	return nil
}

func quarantineAdapterRecordFailure(path, adapter string, lineNumber int, record adapterRecord, diagnostic string, quarantine func(spool.AdapterFailure) error, stats *adapterReplayStats) {
	stats.Malformed++
	stats.addDiagnostic(diagnostic)
	if quarantine == nil {
		stats.QuarantineFailures++
		return
	}
	failure := spool.AdapterFailure{Adapter: adapter, Input: path, Line: lineNumber, RecordBytes: record.Bytes, Digest: record.Digest, Raw: record.Data, Reason: diagnostic, OccurredAt: time.Now().UTC()}
	if quarantineErr := quarantine(failure); quarantineErr != nil {
		stats.QuarantineFailures++
		stats.addDiagnostic(boundedAdapterDiagnostic(fmt.Sprintf("quarantine %s adapter line %d: %v", adapter, lineNumber, quarantineErr)))
	} else {
		stats.Quarantined++
	}
}

func readAdapterRecord(reader *bufio.Reader, maximum int) (adapterRecord, error) {
	if maximum < 1 {
		return adapterRecord{}, errors.New("adapter record maximum must be positive")
	}
	hasher := sha256.New()
	record := adapterRecord{Data: make([]byte, 0, min(maximum, 64<<10))}
	for {
		fragment, prefix, err := reader.ReadLine()
		if len(fragment) > 0 {
			_, _ = hasher.Write(fragment)
			if record.Bytes <= int(^uint(0)>>1)-len(fragment) {
				record.Bytes += len(fragment)
			} else {
				record.Bytes = int(^uint(0) >> 1)
			}
			remaining := maximum - len(record.Data)
			if remaining > 0 {
				record.Data = append(record.Data, fragment[:min(remaining, len(fragment))]...)
			}
			if record.Bytes > maximum {
				record.Oversized = true
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && record.Bytes > 0 {
				break
			}
			return adapterRecord{}, err
		}
		if !prefix {
			break
		}
	}
	record.Digest = hex.EncodeToString(hasher.Sum(nil))
	return record, nil
}

func (stats *adapterReplayStats) addDiagnostic(value string) {
	if len(stats.Diagnostics) < maxAdapterDiagnostics {
		stats.Diagnostics = append(stats.Diagnostics, value)
	}
}

func boundedAdapterDiagnostic(value string) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	if len(value) <= 1024 {
		return value
	}
	value = value[:1024]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func writeAdapterDiagnostics(environment Environment, stats adapterReplayStats) {
	for _, diagnostic := range stats.Diagnostics {
		fmt.Fprintln(environment.Stderr, diagnostic)
	}
	if omitted := stats.Malformed + stats.QuarantineFailures - len(stats.Diagnostics); omitted > 0 {
		fmt.Fprintf(environment.Stderr, "%d additional adapter diagnostics omitted from console output; bounded quarantine metadata remains available.\n", omitted)
	}
}
