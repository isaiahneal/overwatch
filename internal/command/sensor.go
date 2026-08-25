package command

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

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
		result := map[string]any{"sensor_id": cfg.Sensor.ID, "capability": capability, "spool": stats, "host_intelligence": map[string]any{"enabled": cfg.HostIntelligence.Enabled, "interval": cfg.HostIntelligence.Interval.Value().String(), "max_processes": cfg.HostIntelligence.MaxProcesses, "max_files": cfg.HostIntelligence.MaxFiles}}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, result)
		} else {
			fmt.Fprintf(environment.Stdout, "Sensor: %s\nBackend: %s\nLive capture: %v\nInterfaces: %v\nHost intelligence: %v (%s interval)\nSpool: %d events, %d/%d bytes\nDiagnostic: %s\n", cfg.Sensor.ID, capability.Backend, capability.Available, capability.Interfaces, cfg.HostIntelligence.Enabled, cfg.HostIntelligence.Interval.Value(), stats.Events, stats.Bytes, stats.MaxBytes, capability.Diagnostic)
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

func runSensor(parent context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	flags := flag.NewFlagSet("sensor run", flag.ContinueOnError)
	flags.SetOutput(environment.Stderr)
	pcapPath := flags.String("pcap", "", "replay a PCAP file instead of live capture")
	zeekPath := flags.String("zeek", "", "ingest a Zeek JSON conn.log fixture or export")
	suricataPath := flags.String("suricata", "", "ingest a Suricata EVE JSON flow fixture or export")
	interfaceName := flags.String("interface", cfg.Capture.Interface, "capture interface")
	hostOnly := flags.Bool("host-only", false, "run host intelligence without packet capture")
	noHostMonitor := flags.Bool("no-host-monitor", false, "disable host intelligence for this sensor run")
	if err := flags.Parse(args); err != nil {
		return ExitUsage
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
	replayed, replayErr := sensorSpool.Replay(ctx, func(ctx context.Context, event contracts.Event) error {
		return client.SendWithRetry(ctx, event, 2)
	})
	if replayErr != nil {
		fmt.Fprintf(environment.Stderr, "control plane still unavailable after bounded replay retry; %d older events replayed and remaining events stay durable: %v\n", replayed, replayErr)
	}
	emit := func(event contracts.Event) error {
		if err := events.Validate(event, time.Now().UTC()); err != nil {
			return fmt.Errorf("sensor produced invalid event: %w", err)
		}
		if err := client.SendWithRetry(ctx, event, 2); err != nil {
			if spoolErr := sensorSpool.Enqueue(event); spoolErr != nil {
				if errors.Is(spoolErr, spool.ErrFull) {
					return fmt.Errorf("%w; backpressure stopped capture rather than dropping old evidence", spoolErr)
				}
				return spoolErr
			}
		}
		return nil
	}
	if *hostOnly {
		if *pcapPath != "" || *zeekPath != "" || *suricataPath != "" || *interfaceName != "" {
			return usageError(environment, "sensor run --host-only cannot be combined with network inputs")
		}
		if *noHostMonitor || !cfg.HostIntelligence.Enabled {
			return usageError(environment, "host intelligence is disabled")
		}
		if err := watchHost(ctx, cfg, emit, func(err error) { fmt.Fprintln(environment.Stderr, err) }); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		fmt.Fprintln(environment.Stdout, "Host intelligence stopped cleanly; pending events remain in the durable spool.")
		return ExitOK
	}
	aggregator, err := flows.New(cfg.Sensor.QueueCapacity, 30*time.Second, 5*time.Minute)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUsage
	}
	aggregate := func(event contracts.Event) error {
		if event.Transport != "tcp" && event.Transport != "udp" {
			return emit(event)
		}
		flushed, addErr := aggregator.Add(event)
		for _, aggregateEvent := range flushed {
			if err := emit(aggregateEvent); err != nil {
				return err
			}
		}
		return addErr
	}
	flush := func() error {
		for _, aggregateEvent := range aggregator.FlushAll() {
			if err := emit(aggregateEvent); err != nil {
				return err
			}
		}
		return nil
	}
	decodeOptions := capture.DecodeOptions{SensorID: cfg.Sensor.ID, Interface: *interfaceName, IncludeDNS: true, RedactDomains: cfg.Privacy.RedactDomains}
	selectedInputs := 0
	for _, value := range []string{*pcapPath, *zeekPath, *suricataPath, *interfaceName} {
		if value != "" {
			selectedInputs++
		}
	}
	if selectedInputs != 1 {
		return usageError(environment, "sensor run requires exactly one of --pcap, --zeek, --suricata, or --interface")
	}
	if *pcapPath != "" {
		stats, err := capture.ReplayPCAP(*pcapPath, decodeOptions, aggregate)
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
		return ExitOK
	}
	if *zeekPath != "" {
		if !cfg.Adapters.Zeek.Enabled {
			return usageError(environment, "Zeek adapter is disabled by configuration")
		}
		count, err := replayAdapter(*zeekPath, func(raw []byte) (contracts.Event, error) {
			return adapters.ParseZeekConnection(raw, adapters.Options{SensorID: cfg.Sensor.ID})
		}, emit)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		fmt.Fprintf(environment.Stdout, "Zeek replay complete: %d normalized flow events.\n", count)
		return ExitOK
	}
	if *suricataPath != "" {
		if !cfg.Adapters.Suricata.Enabled {
			return usageError(environment, "Suricata adapter is disabled by configuration")
		}
		count, err := replayAdapter(*suricataPath, func(raw []byte) (contracts.Event, error) {
			return adapters.ParseSuricataFlow(raw, adapters.Options{SensorID: cfg.Sensor.ID})
		}, emit)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		fmt.Fprintf(environment.Stdout, "Suricata replay complete: %d normalized flow events.\n", count)
		return ExitOK
	}
	backend := capture.NewLiveBackend()
	hostContext, stopHost := context.WithCancel(ctx)
	if cfg.HostIntelligence.Enabled && !*noHostMonitor {
		go func() {
			if hostErr := watchHost(hostContext, cfg, emit, func(err error) { fmt.Fprintln(environment.Stderr, err) }); hostErr != nil && !errors.Is(hostErr, context.Canceled) {
				fmt.Fprintln(environment.Stderr, "host intelligence:", hostErr)
			}
		}()
	}
	err = backend.Capture(ctx, capture.LiveOptions{DecodeOptions: decodeOptions, SnapshotLength: 65535, ReadTimeout: time.Second}, aggregate)
	stopHost()
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	if err := flush(); err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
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

func replayAdapter(path string, parse func([]byte) (contracts.Event, error), emit func(contracts.Event) error) (int, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open adapter input: %w", err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	count := 0
	for scanner.Scan() {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		event, err := parse(append([]byte(nil), scanner.Bytes()...))
		if err != nil {
			return count, fmt.Errorf("adapter line %d: %w", count+1, err)
		}
		if err := emit(event); err != nil {
			return count, err
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("read adapter input: %w", err)
	}
	return count, nil
}
