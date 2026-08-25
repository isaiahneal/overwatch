package command

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/enrichment"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

const (
	datasetASN          = "asn"
	datasetOUI          = "oui"
	datasetPublicSuffix = "public-suffix"
	datasetCloudRanges  = "cloud-ranges"

	datasetUpdateTimeout     = 30 * time.Second
	datasetDialTimeout       = 10 * time.Second
	datasetHeaderTimeout     = 15 * time.Second
	datasetMaxRedirects      = 3
	datasetMaxErrorBytes     = 2048
	datasetMaxASNNetworks    = 4_000_000
	datasetMaxPublicSuffixes = 250_000
	datasetDefaultMaxAge     = 30 * 24 * time.Hour
	cloudRangesFormatV1      = "overwatch-cloud-ranges-v1"
)

// cloudRangesDocument is Overwatch's bounded local interchange format for a
// combined cloud dataset. It intentionally does not attempt to merge live
// provider feeds during event ingestion. Operators prepare or download one
// document shaped as:
//
//	{"format":"overwatch-cloud-ranges-v1","version":"2026-08-25",
//	 "prefixes":[{"prefix":"203.0.113.0/24","provider":"aws",
//	 "service":"EC2","region":"us-east-1"}]}
//
// A valid replacement contains at least one prefix for aws, azure, gcp, and
// cloudflare. This prevents a partial provider feed from silently replacing a
// complete last-known-good dataset.
type cloudRangesDocument struct {
	Format   string                 `json:"format"`
	Version  string                 `json:"version"`
	Prefixes []cloudRangeJSONRecord `json:"prefixes"`
}

type cloudRangeJSONRecord struct {
	Prefix   string `json:"prefix"`
	Provider string `json:"provider"`
	Service  string `json:"service,omitempty"`
	Region   string `json:"region,omitempty"`
}

type datasetSpec struct {
	Name         string
	Type         string
	Source       string
	Path         string
	Format       string
	MaximumBytes int64
	MaxAge       time.Duration
}

type datasetValidation struct {
	Checksum    string
	Version     string
	RecordCount int64
	SizeBytes   int64
}

type datasetRegistry interface {
	ListDatasets(context.Context) ([]contracts.DatasetState, error)
	UpsertDataset(context.Context, contracts.DatasetState) error
}

type datasetActionResult struct {
	Name    string                 `json:"name"`
	Action  string                 `json:"action"`
	Success bool                   `json:"success"`
	Dataset contracts.DatasetState `json:"dataset"`
	Error   string                 `json:"error,omitempty"`
	cause   error
}

type datasetListResult struct {
	Datasets []contracts.DatasetState `json:"datasets"`
}

type datasetActionResults struct {
	Results []datasetActionResult `json:"results"`
}

func runDatasetCommand(ctx context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	specs := configuredDatasetSpecs(cfg)
	if len(args) == 0 {
		return datasetUsage(environment)
	}

	action := args[0]
	datasetName := ""
	importPath := ""
	updateAll := false
	reenrichCursor := ""
	reenrichLimit := postgres.MaxReenrichmentBatch
	switch action {
	case "list":
		if len(args) != 1 {
			return datasetUsage(environment)
		}
	case "status":
		if len(args) > 2 {
			return datasetUsage(environment)
		}
		if len(args) == 2 {
			for index, value := range args {
				if index == 1 {
					datasetName = value
				}
			}
			if findDatasetSpec(specs, datasetName) == nil {
				return unknownDataset(environment, datasetName, jsonOutput)
			}
		}
	case "import":
		if len(args) != 3 {
			return datasetUsage(environment)
		}
		datasetName, importPath = args[1], args[2]
		if findDatasetSpec(specs, datasetName) == nil {
			return unknownDataset(environment, datasetName, jsonOutput)
		}
	case "update":
		if len(args) != 2 {
			return datasetUsage(environment)
		}
		datasetName = args[1]
		updateAll = datasetName == "--all"
		if !updateAll && findDatasetSpec(specs, datasetName) == nil {
			return unknownDataset(environment, datasetName, jsonOutput)
		}
	case "re-enrich":
		flags := flag.NewFlagSet("dataset re-enrich", flag.ContinueOnError)
		flags.SetOutput(environment.Stderr)
		flags.StringVar(&reenrichCursor, "cursor", "", "resume cursor from the previous bounded batch")
		flags.IntVar(&reenrichLimit, "limit", postgres.MaxReenrichmentBatch, "maximum flow, domain, and asset rows to process in this batch")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return datasetUsage(environment)
		}
	default:
		return datasetUsage(environment)
	}

	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	defer store.Close()
	if err := requireCurrentSchema(ctx, store.Pool()); err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	if action == "re-enrich" {
		if err := store.ConfigureLocalEnrichmentContext(ctx, cfg.Enrichment); err != nil {
			fmt.Fprintln(environment.Stderr, err)
			return ExitUnavailable
		}
		result, err := store.ReenrichHistory(ctx, reenrichCursor, reenrichLimit)
		if err != nil {
			fmt.Fprintln(environment.Stderr, err)
			if errors.Is(err, postgres.ErrInvalidReenrichmentInput) {
				return ExitUsage
			}
			return ExitUnavailable
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, result)
		} else {
			fmt.Fprintf(environment.Stdout, "Re-enrichment batch: %d flows examined, %d updated, %d cleared; %d domain rows updated; %d OUI assets examined, %d updated, %d cleared (generation %d).\n", result.ExaminedFlows, result.UpdatedFlows, result.ClearedFlows, result.UpdatedDomains, result.ExaminedAssets, result.UpdatedAssets, result.ClearedAssets, result.ActiveGeneration)
			if result.Complete {
				fmt.Fprintln(environment.Stdout, "Historical re-enrichment is complete.")
			} else {
				fmt.Fprintf(environment.Stdout, "Resume with: overwatch dataset re-enrich --cursor %s\n", result.NextCursor)
			}
		}
		return ExitOK
	}

	stored, err := store.ListDatasets(ctx)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	storedByName := make(map[string]contracts.DatasetState, len(stored))
	for _, item := range stored {
		storedByName[item.Name] = item
	}

	switch action {
	case "list", "status":
		states := configuredDatasetStates(specs, storedByName)
		if action == "status" && datasetName != "" {
			state := states[indexDatasetSpec(specs, datasetName)]
			if jsonOutput {
				writePrettyJSON(environment.Stdout, state)
			} else {
				printDatasetStatus(environment.Stdout, state)
			}
			return ExitOK
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, datasetListResult{Datasets: states})
		} else {
			printDatasetList(environment.Stdout, states)
		}
		return ExitOK
	case "import":
		spec := *findDatasetSpec(specs, datasetName)
		state, attemptErr := importDataset(ctx, store, spec, storedByName[spec.Name], importPath, time.Now().UTC())
		result := newDatasetActionResult(spec.Name, "import", state, attemptErr)
		return printDatasetAction(environment, result, jsonOutput)
	case "update":
		if !updateAll {
			spec := *findDatasetSpec(specs, datasetName)
			state, attemptErr := updateDataset(ctx, store, spec, storedByName[spec.Name], time.Now().UTC())
			result := newDatasetActionResult(spec.Name, "update", state, attemptErr)
			return printDatasetAction(environment, result, jsonOutput)
		}
		results := make([]datasetActionResult, 0, len(specs))
		exitCode := ExitOK
		for _, spec := range specs {
			state, attemptErr := updateDataset(ctx, store, spec, storedByName[spec.Name], time.Now().UTC())
			results = append(results, newDatasetActionResult(spec.Name, "update", state, attemptErr))
			if attemptErr != nil {
				exitCode = ExitUnavailable
			} else {
				storedByName[spec.Name] = state
			}
		}
		if jsonOutput {
			writePrettyJSON(environment.Stdout, datasetActionResults{Results: results})
		} else {
			for _, result := range results {
				printDatasetActionLine(environment, result)
			}
		}
		return exitCode
	}
	return ExitUsage
}

func datasetUsage(environment Environment) int {
	return usageError(environment, "usage: overwatch dataset <list|status [name]|update <name>|update --all|import <name> <path>|re-enrich [--cursor value] [--limit 1..500]>")
}

func unknownDataset(environment Environment, name string, jsonOutput bool) int {
	err := fmt.Sprintf("unknown dataset %q; supported names are asn, oui, public-suffix, and cloud-ranges", name)
	if jsonOutput {
		writePrettyJSON(environment.Stdout, map[string]string{"error": err})
	} else {
		fmt.Fprintln(environment.Stderr, err)
	}
	return ExitNotFound
}

func configuredDatasetSpecs(cfg config.Config) []datasetSpec {
	maximum := cfg.Enrichment.MaxDatasetBytes
	parserMaximum := int64(enrichment.DefaultMaxDatasetBytes)
	boundedParserMaximum := maximum
	if boundedParserMaximum <= 0 || boundedParserMaximum > parserMaximum {
		boundedParserMaximum = parserMaximum
	}
	return []datasetSpec{
		{Name: datasetASN, Type: "asn", Source: cfg.Enrichment.ASN.Source, Path: cfg.Enrichment.ASN.Path, Format: "maxmind-mmdb", MaximumBytes: maximum, MaxAge: cfg.Enrichment.DatasetMaxAge.Value()},
		{Name: datasetOUI, Type: "vendor-prefix", Source: cfg.Enrichment.OUI.Source, Path: cfg.Enrichment.OUI.Path, Format: "ieee-registry-csv", MaximumBytes: boundedParserMaximum, MaxAge: cfg.Enrichment.DatasetMaxAge.Value()},
		{Name: datasetPublicSuffix, Type: "domain-suffix", Source: cfg.Enrichment.PublicSuffix.Source, Path: cfg.Enrichment.PublicSuffix.Path, Format: "public-suffix-list", MaximumBytes: boundedParserMaximum, MaxAge: cfg.Enrichment.DatasetMaxAge.Value()},
		{Name: datasetCloudRanges, Type: "cloud-prefix", Source: cfg.Enrichment.CloudRanges.Source, Path: cfg.Enrichment.CloudRanges.Path, Format: cloudRangesFormatV1, MaximumBytes: boundedParserMaximum, MaxAge: cfg.Enrichment.DatasetMaxAge.Value()},
	}
}

func findDatasetSpec(specs []datasetSpec, name string) *datasetSpec {
	name = strings.ToLower(strings.TrimSpace(name))
	for index := range specs {
		if specs[index].Name == name {
			return &specs[index]
		}
	}
	return nil
}

func indexDatasetSpec(specs []datasetSpec, name string) int {
	name = strings.ToLower(strings.TrimSpace(name))
	for index := range specs {
		if specs[index].Name == name {
			return index
		}
	}
	return -1
}

func configuredDatasetStates(specs []datasetSpec, stored map[string]contracts.DatasetState) []contracts.DatasetState {
	return configuredDatasetStatesAt(specs, stored, time.Now().UTC())
}

func configuredDatasetStatesAt(specs []datasetSpec, stored map[string]contracts.DatasetState, now time.Time) []contracts.DatasetState {
	states := make([]contracts.DatasetState, 0, len(specs))
	for _, spec := range specs {
		state := initialDatasetState(spec, stored[spec.Name])
		if state.ExpiresAt != nil {
			state.Stale = !state.ExpiresAt.After(now)
		}
		if state.Valid {
			info, err := os.Stat(spec.Path)
			switch {
			case err != nil:
				state.Valid = false
				state.LastError = appendDatasetError(state.LastError, "last validated file is unavailable")
			case !info.Mode().IsRegular():
				state.Valid = false
				state.LastError = appendDatasetError(state.LastError, "last validated path is not a regular file")
			case info.Size() < 1 || info.Size() > spec.MaximumBytes:
				state.Valid = false
				state.LastError = appendDatasetError(state.LastError, "last validated file is outside the configured size bound")
			}
		}
		states = append(states, state)
	}
	return states
}

func initialDatasetState(spec datasetSpec, stored contracts.DatasetState) contracts.DatasetState {
	configuredPath := filepath.Clean(strings.TrimSpace(spec.Path))
	if strings.TrimSpace(spec.Path) == "" {
		configuredPath = ""
	}
	sameIdentity := stored.Name == spec.Name && filepath.Clean(stored.LocalPath) == configuredPath && stored.Format == spec.Format
	state := stored
	if !sameIdentity {
		state = contracts.DatasetState{}
	}
	state.Name = spec.Name
	state.Type = spec.Type
	state.Source = safeDatasetSource(spec.Source)
	state.LocalPath = configuredPath
	state.Format = spec.Format
	return state
}

func safeDatasetSource(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "operator-managed local dataset"
	}
	if len(raw) > 1024 {
		return "configured dataset source"
	}
	parsed, err := url.Parse(raw)
	if err == nil && parsed.Scheme != "" {
		if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "configured remote dataset source"
		}
	}
	return raw
}

func importDataset(ctx context.Context, registry datasetRegistry, spec datasetSpec, previous contracts.DatasetState, sourcePath string, attemptedAt time.Time) (contracts.DatasetState, error) {
	state := initialDatasetState(spec, previous)
	state.LastUpdateAttempt = timePointer(attemptedAt)
	file, err := os.Open(filepath.Clean(sourcePath))
	if err != nil {
		return persistDatasetFailure(ctx, registry, state, fmt.Errorf("open import source: %w", err))
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return persistDatasetFailure(ctx, registry, state, fmt.Errorf("inspect import source: %w", err))
	}
	if !info.Mode().IsRegular() {
		return persistDatasetFailure(ctx, registry, state, errors.New("import source must be a regular file"))
	}

	replacement, err := beginDatasetReplacement(ctx, spec, file)
	if err != nil {
		return persistDatasetFailure(ctx, registry, state, err)
	}
	state = successfulDatasetState(state, replacement.validation, attemptedAt, spec.MaxAge)
	state.ImportedAt = timePointer(attemptedAt)
	state.DownloadedAt = nil
	if err := registry.UpsertDataset(ctx, state); err != nil {
		return rollbackDatasetReplacement(spec, previous, attemptedAt, replacement, fmt.Errorf("record imported dataset state: %w", err))
	}
	if err := replacement.finalize(); err != nil {
		return state, fmt.Errorf("finalize imported dataset replacement: %w", err)
	}
	return state, nil
}

func updateDataset(ctx context.Context, registry datasetRegistry, spec datasetSpec, previous contracts.DatasetState, attemptedAt time.Time) (contracts.DatasetState, error) {
	state := initialDatasetState(spec, previous)
	state.LastUpdateAttempt = timePointer(attemptedAt)
	remoteURL, err := parseDatasetUpdateURL(spec.Source)
	if err != nil {
		return persistDatasetFailure(ctx, registry, state, err)
	}

	requestContext, cancel := context.WithTimeout(ctx, datasetUpdateTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, remoteURL.String(), nil)
	if err != nil {
		return persistDatasetFailure(ctx, registry, state, errors.New("create bounded dataset update request"))
	}
	request.Header.Set("Accept", "application/octet-stream, application/json, text/plain;q=0.9")
	request.Header.Set("User-Agent", "Overwatch-dataset-updater/1")
	client := newDatasetHTTPClient()
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return persistDatasetFailure(ctx, registry, state, errors.New("bounded HTTPS dataset update failed"))
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return persistDatasetFailure(ctx, registry, state, fmt.Errorf("dataset update returned HTTP %d", response.StatusCode))
	}
	if response.ContentLength > spec.MaximumBytes {
		return persistDatasetFailure(ctx, registry, state, fmt.Errorf("dataset update exceeds the %d-byte limit", spec.MaximumBytes))
	}

	replacement, err := beginDatasetReplacement(requestContext, spec, response.Body)
	if err != nil {
		return persistDatasetFailure(ctx, registry, state, err)
	}
	state = successfulDatasetState(state, replacement.validation, attemptedAt, spec.MaxAge)
	state.DownloadedAt = timePointer(attemptedAt)
	state.ImportedAt = nil
	if err := registry.UpsertDataset(ctx, state); err != nil {
		return rollbackDatasetReplacement(spec, previous, attemptedAt, replacement, fmt.Errorf("record downloaded dataset state: %w", err))
	}
	if err := replacement.finalize(); err != nil {
		return state, fmt.Errorf("finalize downloaded dataset replacement: %w", err)
	}
	return state, nil
}

func parseDatasetUpdateURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("dataset has no credential-free HTTPS update URL; use dataset import instead")
	}
	return parsed, nil
}

func newDatasetHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   datasetDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:      true,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    datasetDialTimeout,
		ResponseHeaderTimeout:  datasetHeaderTimeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   datasetUpdateTimeout,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) > datasetMaxRedirects {
				return errors.New("dataset update exceeded redirect limit")
			}
			if _, err := parseDatasetUpdateURL(request.URL.String()); err != nil {
				return errors.New("dataset update redirect was not credential-free HTTPS")
			}
			return nil
		},
	}
}

func replaceDatasetAtomically(ctx context.Context, spec datasetSpec, source io.Reader) (datasetValidation, error) {
	replacement, err := beginDatasetReplacement(ctx, spec, source)
	if err != nil {
		return datasetValidation{}, err
	}
	if err := replacement.finalize(); err != nil {
		return replacement.validation, fmt.Errorf("finalize dataset replacement: %w", err)
	}
	return replacement.validation, nil
}

type datasetReplacement struct {
	validation  datasetValidation
	destination string
	backupPath  string
	finalized   bool
}

func (replacement *datasetReplacement) finalize() error {
	if replacement == nil || replacement.finalized {
		return nil
	}
	if replacement.backupPath != "" {
		if err := os.Remove(replacement.backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := datasetSyncDirectory(filepath.Dir(replacement.destination)); err != nil {
			return fmt.Errorf("fsync dataset directory after recovery-file cleanup: %w", err)
		}
	}
	replacement.finalized = true
	return nil
}

func (replacement *datasetReplacement) rollback() error {
	if replacement == nil || replacement.finalized {
		return nil
	}
	var err error
	if replacement.backupPath != "" {
		err = os.Rename(replacement.backupPath, replacement.destination)
	} else {
		err = os.Remove(replacement.destination)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	if err != nil {
		return err
	}
	if err := datasetSyncDirectory(filepath.Dir(replacement.destination)); err != nil {
		return fmt.Errorf("fsync dataset directory after rollback: %w", err)
	}
	replacement.finalized = true
	return nil
}

var datasetSyncDirectory = syncDirectory

func beginDatasetReplacement(ctx context.Context, spec datasetSpec, source io.Reader) (*datasetReplacement, error) {
	if spec.MaximumBytes <= 0 {
		return nil, errors.New("dataset byte limit must be positive")
	}
	destination := filepath.Clean(strings.TrimSpace(spec.Path))
	if strings.TrimSpace(spec.Path) == "" || destination == "." || filepath.Base(destination) == "." {
		return nil, errors.New("dataset destination path is required")
	}
	directory := filepath.Dir(destination)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return nil, fmt.Errorf("prepare dataset directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, "."+filepath.Base(destination)+".tmp-*")
	if err != nil {
		return nil, fmt.Errorf("create staged dataset: %w", err)
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o640); err != nil {
		return nil, fmt.Errorf("set staged dataset permissions: %w", err)
	}

	digest := sha256.New()
	written, err := io.Copy(io.MultiWriter(temporary, digest), io.LimitReader(datasetContextReader{Context: ctx, Reader: source}, spec.MaximumBytes+1))
	if err != nil {
		return nil, fmt.Errorf("stage dataset: %w", err)
	}
	if written > spec.MaximumBytes {
		return nil, fmt.Errorf("dataset exceeds the %d-byte limit", spec.MaximumBytes)
	}
	if written == 0 {
		return nil, errors.New("dataset is empty")
	}
	if err := temporary.Sync(); err != nil {
		return nil, fmt.Errorf("fsync staged dataset: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return nil, fmt.Errorf("close staged dataset: %w", err)
	}

	validation, err := validateStagedDataset(spec, temporaryPath)
	if err != nil {
		return nil, fmt.Errorf("validate %s dataset: %w", spec.Name, err)
	}
	validation.Checksum = "sha256:" + hex.EncodeToString(digest.Sum(nil))
	validation.SizeBytes = written
	backupPath, err := backupCurrentDataset(destination, spec.MaximumBytes)
	if err != nil {
		return nil, fmt.Errorf("preserve current dataset: %w", err)
	}
	backupOwned := backupPath != ""
	defer func() {
		if backupOwned {
			_ = os.Remove(backupPath)
		}
	}()
	if err := os.Rename(temporaryPath, destination); err != nil {
		return nil, fmt.Errorf("atomically replace dataset: %w", err)
	}
	committed = true
	backupOwned = false
	replacement := &datasetReplacement{validation: validation, destination: destination, backupPath: backupPath}
	if err := datasetSyncDirectory(directory); err != nil {
		if rollbackErr := replacement.rollback(); rollbackErr != nil {
			return nil, errors.Join(fmt.Errorf("fsync dataset directory after replacement: %w", err), fmt.Errorf("restore previous dataset after directory sync failure: %w", rollbackErr))
		}
		return nil, fmt.Errorf("fsync dataset directory after replacement; restored previous dataset: %w", err)
	}
	return replacement, nil
}

func backupCurrentDataset(destination string, maximumBytes int64) (string, error) {
	info, err := os.Lstat(destination)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("current dataset is not a regular file")
	}
	directory := filepath.Dir(destination)
	placeholder, err := os.CreateTemp(directory, "."+filepath.Base(destination)+".rollback-*")
	if err != nil {
		return "", err
	}
	backupPath := placeholder.Name()
	if err := placeholder.Close(); err != nil {
		_ = os.Remove(backupPath)
		return "", err
	}
	if err := os.Remove(backupPath); err != nil {
		return "", err
	}
	if err := os.Link(destination, backupPath); err == nil {
		return backupPath, nil
	}

	current, err := os.Open(destination)
	if err != nil {
		return "", err
	}
	defer current.Close()
	backup, err := os.OpenFile(backupPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		_ = backup.Close()
		if !keep {
			_ = os.Remove(backupPath)
		}
	}()
	copied, err := io.Copy(backup, io.LimitReader(current, maximumBytes+1))
	if err != nil {
		return "", err
	}
	if copied > maximumBytes {
		return "", fmt.Errorf("current dataset exceeds the %d-byte recovery limit", maximumBytes)
	}
	if err := backup.Sync(); err != nil {
		return "", err
	}
	if err := backup.Close(); err != nil {
		return "", err
	}
	keep = true
	return backupPath, nil
}

type datasetContextReader struct {
	context.Context
	io.Reader
}

func (reader datasetContextReader) Read(buffer []byte) (int, error) {
	select {
	case <-reader.Done():
		return 0, reader.Err()
	default:
		return reader.Reader.Read(buffer)
	}
}

func validateStagedDataset(spec datasetSpec, path string) (datasetValidation, error) {
	switch spec.Name {
	case datasetASN:
		return validateASNDataset(path)
	case datasetOUI:
		return validateOUIDataset(path)
	case datasetPublicSuffix:
		return validatePublicSuffixDataset(path)
	case datasetCloudRanges:
		return validateCloudRangesDataset(path)
	default:
		return datasetValidation{}, fmt.Errorf("unsupported dataset %q", spec.Name)
	}
}

func validateASNDataset(path string) (datasetValidation, error) {
	reader, err := maxminddb.Open(path)
	if err != nil {
		return datasetValidation{}, fmt.Errorf("open MaxMind database: %w", err)
	}
	defer reader.Close()
	databaseType := strings.TrimSpace(reader.Metadata.DatabaseType)
	if databaseType == "" || len(databaseType) > 128 || !strings.Contains(strings.ToUpper(databaseType), "ASN") {
		return datasetValidation{}, errors.New("MaxMind database type is not ASN-compatible")
	}
	type record struct {
		Number       uint32 `maxminddb:"autonomous_system_number"`
		Organization string `maxminddb:"autonomous_system_organization"`
	}
	var count int64
	compatibleRecord := false
	for result := range reader.Networks(maxminddb.SkipEmptyValues()) {
		if err := result.Err(); err != nil {
			return datasetValidation{}, fmt.Errorf("traverse MaxMind database: %w", err)
		}
		count++
		if count > datasetMaxASNNetworks {
			return datasetValidation{}, fmt.Errorf("ASN dataset exceeds %d networks", datasetMaxASNNetworks)
		}
		var item record
		if err := result.Decode(&item); err != nil {
			return datasetValidation{}, fmt.Errorf("decode ASN record: %w", err)
		}
		if len(strings.TrimSpace(item.Organization)) > 512 {
			return datasetValidation{}, errors.New("ASN organization exceeds 512 bytes")
		}
		if item.Number != 0 {
			compatibleRecord = true
		}
	}
	if count == 0 || !compatibleRecord {
		return datasetValidation{}, errors.New("ASN database contains no compatible ASN records")
	}
	version := databaseType
	if reader.Metadata.BuildEpoch != 0 {
		version += "@" + reader.Metadata.BuildTime().UTC().Format(time.RFC3339)
	}
	return datasetValidation{Version: version, RecordCount: count}, nil
}

func validateOUIDataset(path string) (datasetValidation, error) {
	file, err := os.Open(path)
	if err != nil {
		return datasetValidation{}, err
	}
	defer file.Close()
	database, err := enrichment.ParseOUI(file, enrichment.DefaultMaxOUIEntries)
	if err != nil {
		return datasetValidation{}, err
	}
	if database.Len() == 0 {
		return datasetValidation{}, errors.New("OUI dataset contains no assignments")
	}
	return datasetValidation{Version: "ieee-registry-csv-v1", RecordCount: int64(database.Len())}, nil
}

func validatePublicSuffixDataset(path string) (datasetValidation, error) {
	file, err := os.Open(path)
	if err != nil {
		return datasetValidation{}, err
	}
	defer file.Close()
	database, err := enrichment.ParsePublicSuffixList(file, datasetMaxPublicSuffixes)
	if err != nil {
		return datasetValidation{}, err
	}
	return datasetValidation{Version: "public-suffix-list-v1", RecordCount: int64(database.Len())}, nil
}

func validateCloudRangesDataset(path string) (datasetValidation, error) {
	file, err := os.Open(path)
	if err != nil {
		return datasetValidation{}, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var document cloudRangesDocument
	if err := decoder.Decode(&document); err != nil {
		return datasetValidation{}, fmt.Errorf("decode %s JSON: %w", cloudRangesFormatV1, err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return datasetValidation{}, err
	}
	if document.Format != cloudRangesFormatV1 {
		return datasetValidation{}, fmt.Errorf("cloud dataset format must be %q", cloudRangesFormatV1)
	}
	document.Version = strings.TrimSpace(document.Version)
	if len(document.Version) > 256 {
		return datasetValidation{}, errors.New("cloud dataset version exceeds 256 bytes")
	}
	if len(document.Prefixes) == 0 || len(document.Prefixes) > enrichment.DefaultMaxCloudPrefixes {
		return datasetValidation{}, fmt.Errorf("cloud dataset must contain between 1 and %d prefixes", enrichment.DefaultMaxCloudPrefixes)
	}
	entries := make([]enrichment.CloudPrefix, 0, len(document.Prefixes))
	providers := make(map[string]bool, 4)
	for index, item := range document.Prefixes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item.Prefix))
		if err != nil {
			return datasetValidation{}, fmt.Errorf("cloud prefix %d: %w", index, err)
		}
		provider := strings.ToLower(strings.TrimSpace(item.Provider))
		if provider != "aws" && provider != "azure" && provider != "gcp" && provider != "cloudflare" {
			return datasetValidation{}, fmt.Errorf("cloud prefix %d has unsupported provider %q", index, provider)
		}
		if len(strings.TrimSpace(item.Service)) > 128 || len(strings.TrimSpace(item.Region)) > 128 {
			return datasetValidation{}, fmt.Errorf("cloud prefix %d service or region exceeds 128 bytes", index)
		}
		providers[provider] = true
		entries = append(entries, enrichment.CloudPrefix{Prefix: prefix.Masked(), Provider: provider, Service: item.Service, Region: item.Region})
	}
	for _, required := range []string{"aws", "azure", "gcp", "cloudflare"} {
		if !providers[required] {
			return datasetValidation{}, fmt.Errorf("cloud dataset is missing required provider %s", required)
		}
	}
	matcher, err := enrichment.NewCloudMatcher(entries, enrichment.DefaultMaxCloudPrefixes)
	if err != nil {
		return datasetValidation{}, err
	}
	version := document.Version
	if version == "" {
		version = cloudRangesFormatV1
	}
	return datasetValidation{Version: version, RecordCount: int64(matcher.Len())}, nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("dataset contains trailing JSON values")
		}
		return fmt.Errorf("read trailing JSON: %w", err)
	}
	return nil
}

func successfulDatasetState(state contracts.DatasetState, validation datasetValidation, attemptedAt time.Time, maxAge time.Duration) contracts.DatasetState {
	if maxAge <= 0 {
		maxAge = datasetDefaultMaxAge
	}
	attemptedAt = attemptedAt.UTC()
	state.Version = validation.Version
	state.Checksum = validation.Checksum
	state.RecordCount = int64Pointer(validation.RecordCount)
	state.LastValidatedAt = timePointer(attemptedAt)
	state.LastUpdateAttempt = timePointer(attemptedAt)
	state.LastError = ""
	state.ExpiresAt = timePointer(attemptedAt.Add(maxAge))
	state.Stale = false
	state.Valid = true
	return state
}

func rollbackDatasetReplacement(spec datasetSpec, previous contracts.DatasetState, attemptedAt time.Time, replacement *datasetReplacement, cause error) (contracts.DatasetState, error) {
	state := initialDatasetState(spec, previous)
	state.LastUpdateAttempt = timePointer(attemptedAt)
	if err := replacement.rollback(); err != nil {
		combined := errors.Join(cause, fmt.Errorf("restore previous dataset file: %w", err))
		state.Valid = false
		state.LastError = boundedDatasetError(combined)
		return state, combined
	}
	combined := errors.Join(cause, errors.New("validated replacement file was rolled back"))
	state.LastError = boundedDatasetError(combined)
	return state, combined
}

func persistDatasetFailure(ctx context.Context, registry datasetRegistry, state contracts.DatasetState, cause error) (contracts.DatasetState, error) {
	state.LastError = boundedDatasetError(cause)
	if err := registry.UpsertDataset(ctx, state); err != nil {
		return state, errors.Join(cause, fmt.Errorf("record failed dataset attempt: %w", err))
	}
	return state, cause
}

func boundedDatasetError(err error) string {
	if err == nil {
		return ""
	}
	value := strings.ToValidUTF8(strings.Join(strings.Fields(err.Error()), " "), "?")
	if len(value) > datasetMaxErrorBytes {
		value = value[:datasetMaxErrorBytes]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value
}

func appendDatasetError(existing, additional string) string {
	if strings.TrimSpace(existing) == "" {
		return boundedDatasetError(errors.New(additional))
	}
	return boundedDatasetError(errors.New(existing + "; " + additional))
}

func timePointer(value time.Time) *time.Time {
	value = value.UTC()
	return &value
}

func int64Pointer(value int64) *int64 {
	return &value
}

func newDatasetActionResult(name, action string, state contracts.DatasetState, err error) datasetActionResult {
	result := datasetActionResult{Name: name, Action: action, Success: err == nil, Dataset: state, cause: err}
	if err != nil {
		result.Error = boundedDatasetError(err)
	}
	return result
}

func printDatasetAction(environment Environment, result datasetActionResult, jsonOutput bool) int {
	if jsonOutput {
		writePrettyJSON(environment.Stdout, result)
	} else {
		printDatasetActionLine(environment, result)
	}
	if result.Success {
		return ExitOK
	}
	if errors.Is(result.cause, os.ErrNotExist) {
		return ExitNotFound
	}
	return ExitUnavailable
}

func printDatasetActionLine(environment Environment, result datasetActionResult) {
	if result.Success {
		fmt.Fprintf(environment.Stdout, "%s dataset %s successfully: %d records, %s.\n", datasetActionTitle(result.Action), result.Name, datasetRecordCount(result.Dataset), result.Dataset.Checksum)
		return
	}
	fmt.Fprintf(environment.Stderr, "%s dataset %s failed: %s\n", datasetActionTitle(result.Action), result.Name, result.Error)
}

func datasetActionTitle(action string) string {
	switch action {
	case "import":
		return "Imported"
	case "update":
		return "Updated"
	case "":
		return "Dataset"
	default:
		return strings.ToUpper(action[:1]) + action[1:]
	}
}

func printDatasetList(writer io.Writer, states []contracts.DatasetState) {
	table := tabwriter.NewWriter(writer, 2, 4, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tSTATE\tRECORDS\tLAST VALIDATED\tSOURCE")
	for _, state := range states {
		status := "not-imported"
		if state.Valid {
			status = "valid"
		}
		if state.Stale {
			status = "stale"
		}
		if state.LastError != "" && state.Valid {
			if state.Stale {
				status = "stale (update failed)"
			} else {
				status = "valid (update failed)"
			}
		}
		fmt.Fprintf(table, "%s\t%s\t%d\t%s\t%s\n", state.Name, status, datasetRecordCount(state), datasetTime(state.LastValidatedAt), state.Source)
	}
	_ = table.Flush()
}

func printDatasetStatus(writer io.Writer, state contracts.DatasetState) {
	status := "not imported"
	if state.Valid {
		status = "valid"
	}
	if state.Stale {
		status = "stale"
	}
	fmt.Fprintf(writer, "Dataset: %s\nState: %s\nType: %s\nFormat: %s\nSource: %s\nLocal path: %s\nVersion: %s\nChecksum: %s\nRecords: %d\nLast validated: %s\nFresh until: %s\nLast update attempt: %s\n", state.Name, status, state.Type, state.Format, state.Source, state.LocalPath, valueOrDash(state.Version), valueOrDash(state.Checksum), datasetRecordCount(state), datasetTime(state.LastValidatedAt), datasetTime(state.ExpiresAt), datasetTime(state.LastUpdateAttempt))
	if state.LastError != "" {
		fmt.Fprintf(writer, "Last update error: %s\n", state.LastError)
	}
}

func datasetRecordCount(state contracts.DatasetState) int64 {
	if state.RecordCount == nil {
		return 0
	}
	return *state.RecordCount
}

func datasetTime(value *time.Time) string {
	if value == nil || value.IsZero() {
		return "-"
	}
	return value.UTC().Format(time.RFC3339)
}
