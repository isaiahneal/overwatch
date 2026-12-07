package command

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
	"github.com/isaiahneal/overwatch/internal/version"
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
	global := flag.NewFlagSet("overwatch", flag.ContinueOnError)
	global.SetOutput(environment.Stderr)
	configPath := global.String("config", "", "configuration file (default: OVERWATCH_CONFIG, ./overwatch.yaml, then safe built-ins)")
	jsonOutput := global.Bool("json", false, "emit stable JSON")
	if err := global.Parse(args); err != nil {
		return ExitUsage
	}
	remaining := global.Args()
	if len(remaining) == 0 || remaining[0] == "help" || remaining[0] == "--help" || remaining[0] == "-h" {
		printHelp(environment.Stdout)
		return ExitOK
	}
	ctx := context.Background()
	command, commandArgs := remaining[0], remaining[1:]
	// Foundry Lab key generation and explicit fixture replay are entirely local
	// operations. Keep them usable without control-plane configuration, TLS,
	// credentials, or a running Overwatch service. Live export still follows
	// the normal configured client path below.
	if command == "experimental" && len(commandArgs) >= 2 && commandArgs[0] == "foundry" &&
		(commandArgs[1] == "keygen" || commandArgs[1] == "export-fixture") {
		return runFoundryLabCommand(ctx, environment, config.Config{}, commandArgs, *jsonOutput)
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(environment.Stderr, "configuration:", err)
		return ExitUsage
	}
	switch command {
	case "version":
		if *jsonOutput {
			writePrettyJSON(environment.Stdout, version.Current())
		} else {
			fmt.Fprintf(environment.Stdout, "Overwatch %s (%s/%s, %s)\n", version.Version, version.Current().OS, version.Current().Arch, version.Current().GoVersion)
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
		return usageError(environment, "usage: overwatch config validate")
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
		return usageError(environment, "usage: overwatch server run")
	case "sensor":
		return runSensorCommand(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "retention":
		return runRetention(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "auth":
		return runAuthCommand(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "dataset":
		return runDatasetCommand(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "completion":
		return runCompletion(environment, commandArgs)
	case "experimental":
		return runFoundryLabCommand(ctx, environment, cfg, commandArgs, *jsonOutput)
	case "assets", "asset", "flows", "alerts", "investigation", "investigations", "scans", "scan", "suppressions", "export":
		return runAPICommand(ctx, environment, cfg, command, commandArgs, *jsonOutput)
	default:
		return usageError(environment, fmt.Sprintf("unknown command %q", command))
	}
}

func loadConfig(path string) (config.Config, error) {
	if path == "" {
		path = os.Getenv("OVERWATCH_CONFIG")
	}
	if path == "" {
		if _, err := os.Stat("overwatch.yaml"); err == nil {
			path = "overwatch.yaml"
		}
	}
	return config.Load(path)
}

func runMigrate(ctx context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	if len(args) != 1 || (args[0] != "up" && args[0] != "status") {
		return usageError(environment, "usage: overwatch migrate <up|status>")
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
		writeMigrationStatus(environment.Stdout, status)
	}
	return ExitOK
}

func writeMigrationStatus(writer io.Writer, status postgres.MigrationStatus) {
	fmt.Fprintf(writer, "Current migration: %d\nPending: %d\n", status.Current, len(status.Pending))
	for _, name := range status.Pending {
		fmt.Fprintf(writer, "- %s\n", name)
	}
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
	fmt.Fprintf(writer, `Overwatch %s

Local-first network asset intelligence and observability for authorized networks.

Usage:
  overwatch [--config path] [--json] <command>

Core:
  version                         Show exact build metadata
  doctor                          Inspect capture, Nmap, database, config, port, disk
  config validate                 Validate typed configuration and unknown keys
  server run                      Run the network-accessible control plane and web console
  migrate status|up               Inspect or apply PostgreSQL migrations
  retention run [--dry-run]       Apply or preview configured retention windows
  auth login                      Create an expiring CLI session using a non-echoing prompt
  auth logout                     Revoke and remove the current CLI session
  auth status                     Show operator credential and active-session state
  auth set-password               Set one Argon2id operator password using a non-echoing prompt
  auth revoke-sessions            Revoke every operator session
  completion bash|zsh|fish        Generate shell completion

Sensor:
  sensor status                   Show real capture and spool capabilities
  sensor inspect-host             Preview Maxine's bounded host inspection locally
  sensor run --host-only          Watch process, persistence, file, and memory metadata
  sensor run --pcap <path>        Replay a PCAP through authenticated ingestion
  sensor run --zeek <path>        Ingest Zeek JSON conn.log records
  sensor run --suricata <path>    Ingest Suricata EVE flow records
  sensor run --suricata-follow <path>
                                  Follow rotating Suricata EVE records durably
  sensor run --interface <name>   Run the compiled live-capture backend

Discovery and state:
  scan run <cidr> [--profile routine]
  scan list | scan cancel <id>
  assets list | assets show <id>
  assets merge <source> <target> --reason <text>
  assets split <source> --reason <text>
  asset role set <id> <role> [--reason <text>]
  asset timeline <id>
  flows list
  alerts list | alerts tail | alerts acknowledge|resolve|suppress <id>
  investigation list|show|acknowledge|resolve <id>
  scan diff <id>
  suppressions list
  dataset list|status|update|import|re-enrich
  export assets|flows`, version.Version)
	fmt.Fprint(writer, `

Experimental:
  experimental foundry keygen --output PATH
                                  Create an owner-only pseudonym key locally
  experimental foundry export-fixture --fixture PATH --output DIR
    --pseudonym-key-file PATH [--force] [--max-records N] [--max-bytes N]
                                  Replay only an explicit synthetic fixture offline
  experimental foundry export --output DIR --from RFC3339
    --pseudonym-key-file PATH [--to RFC3339] [--allow-partial] [--force]
    [--max-records N] [--max-bytes N]
                                  Write a bounded strict-privacy snapshot for manual upload
`)
}

func trimErrorBody(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 1024 {
		value = value[:1024]
	}
	return value
}
