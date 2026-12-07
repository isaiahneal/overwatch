package command

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/export/foundrylab"
)

const (
	foundryLabUsage        = "usage: overwatch experimental foundry <keygen|export|export-fixture>"
	foundryLabKeygenUsage  = "usage: overwatch experimental foundry keygen --output PATH"
	foundryLabExportUsage  = "usage: overwatch experimental foundry export --output DIR --from RFC3339 [--to RFC3339] --pseudonym-key-file PATH [--allow-partial] [--force] [--max-records N] [--max-bytes N]"
	foundryLabFixtureUsage = "usage: overwatch experimental foundry export-fixture --fixture PATH --output DIR --pseudonym-key-file PATH [--force] [--max-records N] [--max-bytes N]"
)

type foundryLabExportFlags struct {
	OutputDir        string
	From             time.Time
	To               time.Time
	PseudonymKeyFile string
	AllowPartial     bool
	Force            bool
	MaxRecords       int
	MaxBytes         int64
}

type foundryLabFixtureFlags struct {
	Fixture          string
	OutputDir        string
	PseudonymKeyFile string
	Force            bool
	MaxRecords       int
	MaxBytes         int64
}

type foundryLabKeygenReport struct {
	Created bool   `json:"created"`
	Output  string `json:"output"`
}

// runFoundryLabCommand keeps key generation and explicit fixture replay local.
// Only the live export verb constructs a TLS client, resolves a CLI session,
// or contacts the control plane.
func runFoundryLabCommand(ctx context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	if len(args) < 2 || args[0] != "foundry" {
		return usageError(environment, foundryLabUsage)
	}
	switch args[1] {
	case "keygen":
		return runFoundryLabKeygen(environment, args[2:], jsonOutput)
	case "export":
		return runFoundryLabExport(ctx, environment, cfg, args[2:], jsonOutput)
	case "export-fixture":
		return runFoundryLabFixtureExport(ctx, environment, args[2:], jsonOutput)
	default:
		return usageError(environment, foundryLabUsage)
	}
}

func runFoundryLabFixtureExport(parent context.Context, environment Environment, args []string, jsonOutput bool) int {
	parsed, err := parseFoundryLabFixtureArgs(args)
	if err != nil {
		return usageError(environment, fmt.Sprintf("%v\n%s", err, foundryLabFixtureUsage))
	}
	keyContained, err := foundrylab.PathWithinDirectory(parsed.PseudonymKeyFile, parsed.OutputDir)
	if err != nil {
		fmt.Fprintln(environment.Stderr, "inspect Foundry Lab pseudonym key/output containment")
		return ExitUnavailable
	}
	if keyContained {
		return usageError(environment, "--pseudonym-key-file must not be inside --output")
	}
	pseudonymKey, err := foundrylab.LoadKey(parsed.PseudonymKeyFile)
	if err != nil {
		fmt.Fprintf(environment.Stderr, "load Foundry Lab pseudonym key: %v\n", err)
		return ExitUnavailable
	}
	defer clear(pseudonymKey)

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, err := foundrylab.ExportSyntheticFixture(ctx, parsed.Fixture, foundrylab.SyntheticOptions{
		OutputDir:    parsed.OutputDir,
		PseudonymKey: pseudonymKey,
		Force:        parsed.Force,
		MaxRecords:   parsed.MaxRecords,
		MaxBytes:     parsed.MaxBytes,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			fmt.Fprintln(environment.Stderr, "Foundry Lab fixture export cancelled; incomplete output was removed.")
			return ExitUnavailable
		}
		fmt.Fprintf(environment.Stderr, "Foundry Lab fixture export: %v\n", err)
		return ExitUnavailable
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, report)
	} else {
		writeFoundryLabReport(environment.Stdout, report)
		fmt.Fprintln(environment.Stdout, "Source: explicit local synthetic fixture; no Overwatch runtime or Foundry service was contacted.")
	}
	return ExitOK
}

func runFoundryLabKeygen(environment Environment, args []string, jsonOutput bool) int {
	flags := flag.NewFlagSet("experimental foundry keygen", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	output := flags.String("output", "", "owner-only pseudonym key file")
	if err := flags.Parse(args); err != nil {
		return usageError(environment, fmt.Sprintf("%v\n%s", err, foundryLabKeygenUsage))
	}
	if flags.NArg() != 0 || strings.TrimSpace(*output) == "" {
		return usageError(environment, foundryLabKeygenUsage)
	}
	if err := foundrylab.GenerateKey(*output); err != nil {
		fmt.Fprintf(environment.Stderr, "generate Foundry Lab pseudonym key: %v\n", err)
		return ExitUnavailable
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, foundryLabKeygenReport{Created: true, Output: *output})
	} else {
		fmt.Fprintf(environment.Stdout, "Created an owner-only Foundry Lab pseudonym key at %s.\n", *output)
	}
	return ExitOK
}

func runFoundryLabExport(parent context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	// Capture the default upper bound once so parsing, requests, and the final
	// manifest cannot observe different notions of "now".
	frozenNow := time.Now().UTC()
	parsed, err := parseFoundryLabExportArgs(args, frozenNow)
	if err != nil {
		return usageError(environment, fmt.Sprintf("%v\n%s", err, foundryLabExportUsage))
	}
	keyContained, err := foundrylab.PathWithinDirectory(parsed.PseudonymKeyFile, parsed.OutputDir)
	if err != nil {
		fmt.Fprintln(environment.Stderr, "inspect Foundry Lab pseudonym key/output containment")
		return ExitUnavailable
	}
	if keyContained {
		return usageError(environment, "--pseudonym-key-file must not be inside --output")
	}
	pseudonymKey, err := foundrylab.LoadKey(parsed.PseudonymKeyFile)
	if err != nil {
		fmt.Fprintf(environment.Stderr, "load Foundry Lab pseudonym key: %v\n", err)
		return ExitUnavailable
	}
	defer clear(pseudonymKey)

	client, err := controlPlaneHTTPClient(cfg, 20*time.Second)
	if err != nil {
		return printAPIError(environment, err)
	}
	baseURL, err := normalizedCLIInstance(cfg.Server.PublicBaseURL)
	if err != nil {
		return printAPIError(environment, err)
	}
	ctx := context.WithValue(parent, controlPlaneHTTPClientKey{}, client)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, err = withCLISession(ctx, baseURL)
	if err != nil {
		return printAPIError(environment, err)
	}

	report, err := foundrylab.Export(ctx, foundryLabAPISource{baseURL: baseURL}, foundrylab.Options{
		OutputDir:    parsed.OutputDir,
		From:         parsed.From,
		To:           parsed.To,
		PseudonymKey: pseudonymKey,
		AllowPartial: parsed.AllowPartial,
		Force:        parsed.Force,
		MaxRecords:   parsed.MaxRecords,
		MaxBytes:     parsed.MaxBytes,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			fmt.Fprintln(environment.Stderr, "Foundry Lab export cancelled; incomplete output was removed.")
			return ExitUnavailable
		}
		return printAPIError(environment, fmt.Errorf("Foundry Lab export: %w", err))
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, report)
	} else {
		writeFoundryLabReport(environment.Stdout, report)
	}
	return ExitOK
}

func parseFoundryLabExportArgs(args []string, frozenNow time.Time) (foundryLabExportFlags, error) {
	flags := flag.NewFlagSet("experimental foundry export", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	output := flags.String("output", "", "destination bundle directory")
	fromValue := flags.String("from", "", "required inclusive lower time bound (RFC3339)")
	toValue := flags.String("to", "", "exclusive upper time bound (RFC3339; default: command start)")
	keyFile := flags.String("pseudonym-key-file", "", "owner-only local pseudonym key file")
	allowPartial := flags.Bool("allow-partial", false, "emit an unmistakably incomplete bundle when complete enumeration is impossible")
	force := flags.Bool("force", false, "replace an existing non-empty destination")
	maxRecords := flags.Int("max-records", foundrylab.DefaultMaxRecords, "hard maximum emitted object and link records")
	maxBytes := flags.Int64("max-bytes", foundrylab.DefaultMaxBytes, "hard maximum uncompressed bundle bytes")
	if err := flags.Parse(args); err != nil {
		return foundryLabExportFlags{}, err
	}
	if flags.NArg() != 0 {
		return foundryLabExportFlags{}, errors.New("foundry export does not accept positional arguments")
	}
	if strings.TrimSpace(*output) == "" {
		return foundryLabExportFlags{}, errors.New("--output is required")
	}
	if strings.TrimSpace(*fromValue) == "" {
		return foundryLabExportFlags{}, errors.New("--from is required; all-history exports are not permitted")
	}
	if strings.TrimSpace(*keyFile) == "" {
		return foundryLabExportFlags{}, errors.New("--pseudonym-key-file is required")
	}
	from, err := time.Parse(time.RFC3339, *fromValue)
	if err != nil {
		return foundryLabExportFlags{}, fmt.Errorf("invalid --from RFC3339 timestamp: %w", err)
	}
	to := frozenNow
	if strings.TrimSpace(*toValue) != "" {
		to, err = time.Parse(time.RFC3339, *toValue)
		if err != nil {
			return foundryLabExportFlags{}, fmt.Errorf("invalid --to RFC3339 timestamp: %w", err)
		}
	}
	from = from.UTC()
	to = to.UTC()
	if !from.Before(to) {
		return foundryLabExportFlags{}, errors.New("--from must be earlier than --to")
	}
	if *maxRecords < 1 || *maxRecords > foundrylab.HardMaxRecords {
		return foundryLabExportFlags{}, fmt.Errorf("--max-records must be between 1 and %d", foundrylab.HardMaxRecords)
	}
	if *maxBytes < 1 || *maxBytes > foundrylab.HardMaxBytes {
		return foundryLabExportFlags{}, fmt.Errorf("--max-bytes must be between 1 and %d", foundrylab.HardMaxBytes)
	}
	return foundryLabExportFlags{
		OutputDir:        *output,
		From:             from,
		To:               to,
		PseudonymKeyFile: *keyFile,
		AllowPartial:     *allowPartial,
		Force:            *force,
		MaxRecords:       *maxRecords,
		MaxBytes:         *maxBytes,
	}, nil
}

func parseFoundryLabFixtureArgs(args []string) (foundryLabFixtureFlags, error) {
	flags := flag.NewFlagSet("experimental foundry export-fixture", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	fixture := flags.String("fixture", "", "explicit synthetic REST fixture document")
	output := flags.String("output", "", "destination bundle directory")
	keyFile := flags.String("pseudonym-key-file", "", "owner-only local pseudonym key file")
	force := flags.Bool("force", false, "replace an existing non-empty destination")
	maxRecords := flags.Int("max-records", foundrylab.DefaultMaxRecords, "hard maximum emitted object and link records")
	maxBytes := flags.Int64("max-bytes", foundrylab.DefaultMaxBytes, "hard maximum uncompressed bundle bytes")
	if err := flags.Parse(args); err != nil {
		return foundryLabFixtureFlags{}, err
	}
	if flags.NArg() != 0 {
		return foundryLabFixtureFlags{}, errors.New("foundry fixture export does not accept positional arguments")
	}
	if strings.TrimSpace(*fixture) == "" {
		return foundryLabFixtureFlags{}, errors.New("--fixture is required")
	}
	if strings.TrimSpace(*output) == "" {
		return foundryLabFixtureFlags{}, errors.New("--output is required")
	}
	if strings.TrimSpace(*keyFile) == "" {
		return foundryLabFixtureFlags{}, errors.New("--pseudonym-key-file is required")
	}
	if *maxRecords < 1 || *maxRecords > foundrylab.HardMaxRecords {
		return foundryLabFixtureFlags{}, fmt.Errorf("--max-records must be between 1 and %d", foundrylab.HardMaxRecords)
	}
	if *maxBytes < 1 || *maxBytes > foundrylab.HardMaxBytes {
		return foundryLabFixtureFlags{}, fmt.Errorf("--max-bytes must be between 1 and %d", foundrylab.HardMaxBytes)
	}
	return foundryLabFixtureFlags{
		Fixture:          *fixture,
		OutputDir:        *output,
		PseudonymKeyFile: *keyFile,
		Force:            *force,
		MaxRecords:       *maxRecords,
		MaxBytes:         *maxBytes,
	}, nil
}

func writeFoundryLabReport(writer io.Writer, report foundrylab.Report) {
	completeness := "partial"
	if report.Complete {
		completeness = "complete"
	}
	fmt.Fprintf(writer, "Foundry Lab export %s (%s)\n", report.ExportID, completeness)
	fmt.Fprintf(writer, "Time range: %s to %s\n", report.RequestedFrom, report.RequestedTo)
	fmt.Fprintf(writer, "Source: %s (export time basis: %s)\n", report.SourceKind, report.ExportTimeBasis)
	fmt.Fprintf(writer, "Privacy: %s\n", report.PrivacyMode)
	names := make([]string, 0, len(report.DatasetCounts))
	for name := range report.DatasetCounts {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		fmt.Fprintln(writer, "Datasets: none")
	} else {
		parts := make([]string, 0, len(names))
		for _, name := range names {
			parts = append(parts, fmt.Sprintf("%s=%d", name, report.DatasetCounts[name]))
		}
		fmt.Fprintf(writer, "Datasets: %s\n", strings.Join(parts, ", "))
	}
	fmt.Fprintf(writer, "Bytes: %d\nDestination: %s\n", report.TotalBytes, report.Destination)
	for _, warning := range report.Warnings {
		fmt.Fprintf(writer, "Warning: %s\n", warning)
	}
}

// foundryLabAPISource is intentionally only an adapter over the authenticated
// command client stored in the request context. It never creates or owns an
// HTTP client.
type foundryLabAPISource struct {
	baseURL string
}

func (source foundryLabAPISource) GetJSON(ctx context.Context, path string, output any) error {
	endpoint, err := source.endpoint(path)
	if err != nil {
		return err
	}
	return apiJSON(ctx, http.MethodGet, endpoint, nil, output)
}

func (source foundryLabAPISource) GetBytes(ctx context.Context, path string, limit int64) ([]byte, error) {
	if limit < 1 || limit > foundrylab.HardMaxBytes {
		return nil, fmt.Errorf("API byte limit must be between 1 and %d", foundrylab.HardMaxBytes)
	}
	endpoint, err := source.endpoint(path)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if err := applySessionCredential(request); err != nil {
		return nil, err
	}
	response, err := httpClientFromContext(ctx).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		limitedError := &io.LimitedReader{R: response.Body, N: maxAPIErrorResponseBytes + 1}
		data, readErr := io.ReadAll(limitedError)
		if readErr != nil {
			return nil, readErr
		}
		if int64(len(data)) > maxAPIErrorResponseBytes {
			return nil, apiError{Status: response.StatusCode, Body: "response error body exceeds bounded limit"}
		}
		return nil, apiError{Status: response.StatusCode, Body: trimErrorBody(string(data))}
	}
	if response.ContentLength > limit {
		return nil, fmt.Errorf("API response exceeds bounded %d-byte limit", limit)
	}
	data, err := io.ReadAll(&io.LimitedReader{R: response.Body, N: limit + 1})
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("API response exceeds bounded %d-byte limit", limit)
	}
	return data, nil
}

func (source foundryLabAPISource) endpoint(path string) (string, error) {
	reference, err := url.Parse(path)
	if err != nil {
		return "", fmt.Errorf("invalid Foundry Lab API path: %w", err)
	}
	if reference.IsAbs() || reference.Host != "" || reference.User != nil || reference.Opaque != "" || reference.Fragment != "" {
		return "", errors.New("Foundry Lab source requires a local absolute API path, not a URL")
	}
	if !strings.HasPrefix(reference.Path, "/api/v1/") {
		return "", errors.New("Foundry Lab source path must be under /api/v1/")
	}
	if strings.Contains(reference.Path, "//") || strings.HasSuffix(reference.Path, "/") {
		return "", errors.New("Foundry Lab source path must be canonical")
	}
	for _, segment := range strings.Split(reference.Path, "/") {
		if segment == "." || segment == ".." {
			return "", errors.New("Foundry Lab source path must be canonical")
		}
	}
	return strings.TrimSuffix(source.baseURL, "/") + reference.RequestURI(), nil
}
