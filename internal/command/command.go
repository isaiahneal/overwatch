package command

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/isaiahneal/overcast/internal/config"
	"github.com/isaiahneal/overcast/internal/storage/postgres"
	"github.com/isaiahneal/overcast/internal/version"
)

const (
	ExitOK           = 0
	ExitUsage        = 2
	ExitUnavailable  = 3
	ExitNotFound     = 4
	ExitUnauthorized = 5
)

type Environment struct {
	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader
}

func Execute(args []string, environment Environment) int {
	if environment.Stdout == nil {
		environment.Stdout = os.Stdout
	}
	if environment.Stderr == nil {
		environment.Stderr = os.Stderr
	}
	if environment.Stdin == nil {
		environment.Stdin = os.Stdin
	}
	global := flag.NewFlagSet("overcast", flag.ContinueOnError)
	global.SetOutput(environment.Stderr)
	configPath := global.String("config", "", "configuration file (default: OVERCAST_CONFIG, ./overcast.yaml, then safe built-ins)")
	jsonOutput := global.Bool("json", false, "emit stable JSON")
	if err := global.Parse(args); err != nil {
		return ExitUsage
	}
	remaining := global.Args()
	if len(remaining) == 0 || remaining[0] == "help" || remaining[0] == "--help" || remaining[0] == "-h" {
		printHelp(environment.Stdout)
		return ExitOK
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(environment.Stderr, "configuration:", err)
		return ExitUsage
	}
	ctx := context.Background()
	command, commandArgs := remaining[0], remaining[1:]
	switch command {
	case "version":
		if *jsonOutput {
			writePrettyJSON(environment.Stdout, version.Current())
		} else {
			fmt.Fprintf(environment.Stdout, "Overcast %s (%s/%s, %s)\n", version.Version, version.Current().OS, version.Current().Arch, version.Current().GoVersion)
		}
		return ExitOK
	case "doctor":
		return runDoctor(ctx, environment, cfg, *jsonOutput)
	case "config":
		if len(commandArgs) == 1 && commandArgs[0] == "validate" {
			if *jsonOutput {
				writePrettyJSON(environment.Stdout, map[string]any{"valid": true, "config": cfg.Redacted()})
			} else {
				fmt.Fprintln(environment.Stdout, "Configuration is valid. Secrets are not displayed.")
			}
			return ExitOK
		}
		return usageError(environment, "usage: overcast config validate")
	case "migrate":
		return runMigrate(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "server":
		if len(commandArgs) == 1 && commandArgs[0] == "run" {
			if err := runServer(ctx, cfg); err != nil {
				fmt.Fprintln(environment.Stderr, err)
				return ExitUnavailable
			}
			return ExitOK
		}
		return usageError(environment, "usage: overcast server run")
	case "sensor":
		return runSensorCommand(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "demo":
		return runDemoCommand(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "retention":
		return runRetention(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "completion":
		return runCompletion(environment, commandArgs)
	case "assets", "flows", "alerts", "scans", "scan", "export":
		return runAPICommand(ctx, environment, cfg, command, commandArgs, *jsonOutput)
	default:
		return usageError(environment, fmt.Sprintf("unknown command %q", command))
	}
}

func loadConfig(path string) (config.Config, error) {
	if path == "" {
		path = os.Getenv("OVERCAST_CONFIG")
	}
	if path == "" {
		if _, err := os.Stat("overcast.yaml"); err == nil {
			path = "overcast.yaml"
		}
	}
	return config.Load(path)
}

func runMigrate(ctx context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	if len(args) != 1 || (args[0] != "up" && args[0] != "status") {
		return usageError(environment, "usage: overcast migrate <up|status>")
	}
	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	defer store.Close()
	if args[0] == "up" {
		if err := postgres.Migrate(ctx, store.Pool()); err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		fmt.Fprintln(environment.Stdout, "Migrations applied successfully.")
		return ExitOK
	}
	status, err := postgres.Status(ctx, store.Pool())
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, status)
	} else {
		fmt.Fprintf(environment.Stdout, "Current migration: %d\nPending: %d\n", status.Current, len(status.Pending))
	}
	return ExitOK
}

func runDemoCommand(ctx context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	if len(args) != 1 || (args[0] != "load" && args[0] != "run" && args[0] != "reset") {
		return usageError(environment, "usage: overcast demo <load|run|reset>")
	}
	if args[0] == "reset" {
		if err := resetDemo(ctx, cfg); err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		fmt.Fprintln(environment.Stdout, "Deterministic demo data removed. This cannot be recovered unless reloaded.")
		return ExitOK
	}
	loaded, err := loadDemo(ctx, cfg, args[0] == "run")
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, map[string]any{"loaded": loaded, "duplicate_events_ignored": 10 - loaded})
	} else {
		fmt.Fprintf(environment.Stdout, "Demo ready: %d new events loaded; duplicate replays were ignored.\n", loaded)
	}
	if args[0] == "run" {
		fmt.Fprintln(environment.Stdout, "Opening Overcast at http://127.0.0.1:7842")
		if err := runServer(ctx, cfg); err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
	}
	return ExitOK
}

func usageError(environment Environment, message string) int {
	fmt.Fprintln(environment.Stderr, message)
	return ExitUsage
}

func writePrettyJSON(writer io.Writer, value any) {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func printHelp(writer io.Writer) {
	fmt.Fprintln(writer, `Overcast 1.0.0-alpha.1 — Phoenix

Local-first network asset intelligence and observability for authorized networks.

Usage:
  overcast [--config path] [--json] <command>

Core:
  version                         Show exact build metadata
  doctor                          Inspect capture, Nmap, database, config, port, disk
  config validate                 Validate typed configuration and unknown keys
  server run                      Run the localhost control plane and web console
  migrate status|up               Inspect or apply PostgreSQL migrations
  retention run [--dry-run]       Apply or preview configured retention windows
  completion bash|zsh|fish        Generate shell completion

Sensor:
  sensor status                   Show real capture and spool capabilities
  sensor run --pcap <path>        Replay a PCAP through authenticated ingestion
  sensor run --zeek <path>        Ingest Zeek JSON conn.log records
  sensor run --suricata <path>    Ingest Suricata EVE flow records
  sensor run --interface <name>   Run the compiled live-capture backend

Discovery and state:
  scan run <cidr> [--profile routine]
  scan list | scan cancel <id>
  assets list | assets show <id>
  assets merge <source> <target> --reason <text>
  assets split <source> --reason <text>
  flows list
  alerts list | alerts tail | alerts acknowledge|resolve|suppress <id>
  export assets|flows

Demo:
  demo load                       Load deterministic fixtures idempotently
  demo run                        Load fixtures and run the full local console
  demo reset                      Remove only the deterministic demo dataset`)
}

func parseDuration(value string, fallback time.Duration) time.Duration {
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func trimErrorBody(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 1024 {
		value = value[:1024]
	}
	return value
}

func exitForError(err error) int {
	if errors.Is(err, os.ErrNotExist) {
		return ExitNotFound
	}
	return ExitUnavailable
}
