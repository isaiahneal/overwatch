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

	"github.com/isaiahneal/overcast/internal/adapters"
	"github.com/isaiahneal/overcast/internal/capture"
	"github.com/isaiahneal/overcast/internal/config"
	"github.com/isaiahneal/overcast/internal/events"
	"github.com/isaiahneal/overcast/internal/flows"
	clientpackage "github.com/isaiahneal/overcast/internal/sensor"
	"github.com/isaiahneal/overcast/internal/spool"
	"github.com/isaiahneal/overcast/pkg/contracts"
)

func runSensorCommand(parent context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	if len(args) == 0 {
		return usageError(environment, "usage: overcast sensor <status|run>")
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
		result := map[string]any{"sensor_id": cfg.Sensor.ID, "capability": capability, "spool": stats}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, result)
		} else {
			fmt.Fprintf(environment.Stdout, "Sensor: %s\nBackend: %s\nLive capture: %v\nInterfaces: %v\nSpool: %d events, %d/%d bytes\nDiagnostic: %s\n", cfg.Sensor.ID, capability.Backend, capability.Available, capability.Interfaces, stats.Events, stats.Bytes, stats.MaxBytes, capability.Diagnostic)
		}
		return ExitOK
	case "run":
		return runSensor(parent, environment, cfg, args[1:], jsonOutput)
	default:
		return usageError(environment, "usage: overcast sensor <status|run>")
	}
}

func runSensor(parent context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	flags := flag.NewFlagSet("sensor run", flag.ContinueOnError)
	flags.SetOutput(environment.Stderr)
	pcapPath := flags.String("pcap", "", "replay a PCAP file instead of live capture")
	zeekPath := flags.String("zeek", "", "ingest a Zeek JSON conn.log fixture or export")
	suricataPath := flags.String("suricata", "", "ingest a Suricata EVE JSON flow fixture or export")
	interfaceName := flags.String("interface", cfg.Capture.Interface, "capture interface")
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
	client := clientpackage.Client{BaseURL: cfg.Sensor.ControlPlaneURL, Token: os.Getenv("OVERCAST_SENSOR_TOKEN")}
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
	err = backend.Capture(ctx, capture.LiveOptions{DecodeOptions: decodeOptions, SnapshotLength: 65535, ReadTimeout: time.Second}, aggregate)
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
