package foundrylab

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/version"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const maxOpenAPIDocumentBytes = int64(4 << 20)

type collectedSource struct {
	version        version.Info
	apiDigest      string
	sensors        []contracts.Sensor
	assets         []contracts.Asset
	allAssets      map[string]contracts.Asset
	flows          []contracts.Flow
	alerts         []contracts.Alert
	investigations []contracts.Investigation
	evidence       map[string][]contracts.InvestigationEvidence
	scans          []contracts.ScanRun
	meta           map[string]*collectionMeta
	partialReasons []string
	warnings       []string
	budget         recordBudget
}

func Export(ctx context.Context, source Source, options Options) (Report, error) {
	options, err := normalizeOptions(options)
	if err != nil {
		return Report{}, err
	}
	if source == nil {
		return Report{}, errors.New("Foundry Lab export source is required")
	}
	pseudonymizer, err := NewPseudonymizer(options.PseudonymKey)
	if err != nil {
		return Report{}, err
	}
	defer pseudonymizer.clear()
	startedAt := options.Now().UTC()
	exportID := options.ExportID
	if exportID == "" {
		exportID, err = newExportID()
		if err != nil {
			return Report{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	collected := collectedSource{
		allAssets: map[string]contracts.Asset{},
		evidence:  map[string][]contracts.InvestigationEvidence{},
		meta:      map[string]*collectionMeta{},
		// One emitted row is reserved for ExportSnapshot. Collection weights
		// conservatively reserve each source row's maximum object/link expansion.
		budget: recordBudget{maximum: options.MaxRecords - 1},
		warnings: []string{
			"The Overwatch REST API has no shared snapshot token; this bundle is not transactionally consistent.",
			"Collection endpoints have no common server-side upper cutoff; rows are selected against the requested interval by the client after retrieval.",
			"Only selected current domain-attribution facts exposed on included flow records are represented; attribution history is outside the public API projection.",
		},
	}
	if err := source.GetJSON(ctx, "/api/v1/version", &collected.version); err != nil {
		return Report{}, fmt.Errorf("read source version: %w", err)
	}
	collected.version.Version = boundedSoftwareVersion(collected.version.Version)
	openAPI, err := source.GetBytes(ctx, "/api/v1/openapi.yaml", maxOpenAPIDocumentBytes)
	if err != nil {
		return Report{}, fmt.Errorf("read source API contract: %w", err)
	}
	digest := sha256.Sum256(openAPI)
	collected.apiDigest = "sha256:" + hex.EncodeToString(digest[:])
	if err := collectSource(ctx, source, options, &collected); err != nil {
		return Report{}, err
	}
	built, err := buildRecords(ctx, source, options, exportID, startedAt, pseudonymizer, &collected)
	if err != nil {
		return Report{}, err
	}
	var emittedRecords int
	for _, file := range built.Files {
		emittedRecords += len(file.Records)
	}
	if emittedRecords > options.MaxRecords {
		return Report{}, fmt.Errorf("bundle would emit %d records and exceeds the configured %d-record limit", emittedRecords, options.MaxRecords)
	}
	if len(collected.partialReasons) > 0 && !options.AllowPartial {
		return Report{}, fmt.Errorf("export completeness cannot be established: %s", strings.Join(collected.partialReasons, "; "))
	}
	completedAt := options.Now().UTC()
	manifest := buildManifest(options, exportID, startedAt, completedAt, &collected, built)
	totalBytes, err := writeBundle(ctx, options, manifest, built)
	if err != nil {
		return Report{}, err
	}
	counts := make(map[string]int, len(manifest.RecordCounts))
	for name, count := range manifest.RecordCounts {
		counts[name] = count
	}
	return Report{
		ExportID:        exportID,
		RequestedFrom:   formatTime(options.From),
		RequestedTo:     formatTime(options.To),
		SourceKind:      options.sourceKind,
		ExportTimeBasis: options.exportTimeBasis,
		PrivacyMode:     PrivacyMode,
		DatasetCounts:   counts,
		Complete:        manifest.Complete,
		TotalBytes:      totalBytes,
		Destination:     options.OutputDir,
		Warnings:        append([]string(nil), manifest.Warnings...),
	}, nil
}

func normalizeOptions(options Options) (Options, error) {
	if strings.TrimSpace(options.OutputDir) == "" {
		return Options{}, errors.New("export output directory is required")
	}
	outputDir, err := safeOutputDirectory(options.OutputDir)
	if err != nil {
		return Options{}, err
	}
	options.OutputDir = outputDir
	if options.sourceKind == "" {
		options.sourceKind = SourceKindAuthenticatedREST
	}
	if options.sourceKind != SourceKindAuthenticatedREST && options.sourceKind != SourceKindSyntheticFixture {
		return Options{}, errors.New("export source kind is invalid")
	}
	if options.exportTimeBasis == "" {
		options.exportTimeBasis = ExportTimeBasisWallClock
	}
	if options.exportTimeBasis != ExportTimeBasisWallClock && options.exportTimeBasis != ExportTimeBasisFixtureUpper {
		return Options{}, errors.New("export time basis is invalid")
	}
	if options.sourceKind == SourceKindAuthenticatedREST && options.exportTimeBasis != ExportTimeBasisWallClock {
		return Options{}, errors.New("authenticated REST exports must use wall-clock export timestamps")
	}
	if options.sourceKind == SourceKindSyntheticFixture && options.exportTimeBasis != ExportTimeBasisFixtureUpper {
		return Options{}, errors.New("synthetic fixture exports must use the fixture upper bound as their logical export clock")
	}
	if options.From.IsZero() {
		return Options{}, errors.New("export lower time bound is required")
	}
	if options.To.IsZero() {
		return Options{}, errors.New("export upper time bound is required")
	}
	options.From = options.From.UTC()
	options.To = options.To.UTC()
	if !options.From.Before(options.To) {
		return Options{}, errors.New("export lower time bound must be before upper time bound")
	}
	if options.MaxRecords == 0 {
		options.MaxRecords = DefaultMaxRecords
	}
	if options.MaxRecords < 1 || options.MaxRecords > HardMaxRecords {
		return Options{}, fmt.Errorf("max records must be between 1 and %d", HardMaxRecords)
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = DefaultMaxBytes
	}
	if options.MaxBytes < 1 || options.MaxBytes > HardMaxBytes {
		return Options{}, fmt.Errorf("max bytes must be between 1 and %d", HardMaxBytes)
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return options, nil
}

func safeOutputDirectory(raw string) (string, error) {
	if strings.IndexByte(raw, 0) >= 0 {
		return "", errors.New("export output directory is invalid")
	}
	absolute, err := filepath.Abs(filepath.Clean(raw))
	if err != nil {
		return "", errors.New("export output directory is invalid")
	}
	root := filepath.VolumeName(absolute) + string(os.PathSeparator)
	targetInfo, statErr := os.Stat(absolute)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", errors.New("export output directory is invalid")
	}
	if errors.Is(statErr, os.ErrNotExist) {
		targetInfo = nil
	}
	type protectedOutput struct {
		path    string
		message string
	}
	protected := []protectedOutput{
		{path: root, message: "export output directory cannot be a filesystem root"},
	}
	if workingDirectory, workingErr := os.Getwd(); workingErr == nil {
		protected = append(protected, protectedOutput{path: workingDirectory, message: "export output directory cannot replace the current working directory"})
	}
	if homeDirectory, homeErr := os.UserHomeDir(); homeErr == nil {
		protected = append(protected, protectedOutput{path: homeDirectory, message: "export output directory cannot replace the user home directory"})
	}
	if temporaryDirectory := os.TempDir(); temporaryDirectory != "" {
		protected = append(protected, protectedOutput{path: temporaryDirectory, message: "export output directory cannot replace the system temporary directory"})
	}
	for _, guard := range protected {
		matches, compareErr := sameOutputTarget(absolute, targetInfo, guard.path)
		if compareErr != nil {
			return "", errors.New("export output directory is invalid")
		}
		if matches {
			return "", errors.New(guard.message)
		}
	}
	for _, guard := range protected {
		containsProtectedPath, containmentErr := PathWithinDirectory(guard.path, absolute)
		if containmentErr != nil {
			return "", errors.New("export output directory is invalid")
		}
		if containsProtectedPath {
			return "", errors.New(guard.message)
		}
	}
	return absolute, nil
}

func sameOutputTarget(absolute string, targetInfo os.FileInfo, protected string) (bool, error) {
	protectedAbsolute, err := filepath.Abs(filepath.Clean(protected))
	if err != nil {
		return false, err
	}
	if absolute == protectedAbsolute {
		return true, nil
	}
	if targetInfo == nil {
		return false, nil
	}
	protectedInfo, err := os.Stat(protectedAbsolute)
	if err != nil {
		return false, err
	}
	return os.SameFile(targetInfo, protectedInfo), nil
}

func newExportID() (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", errors.New("generate export identity")
	}
	return "export:" + hex.EncodeToString(random), nil
}

func collectSource(ctx context.Context, source Source, options Options, collected *collectedSource) error {
	if err := collectSensors(ctx, source, options, collected); err != nil {
		return err
	}
	assets, err := collectCursorDataset(ctx, source, options, collected, "assets", "/api/v1/assets", false, 1, func(item contracts.Asset) string { return item.ID })
	if err != nil {
		return err
	}
	for _, asset := range assets {
		collected.allAssets[asset.ID] = asset
		if overlaps(asset.FirstSeen, asset.LastSeen, options.From, options.To) {
			collected.assets = append(collected.assets, asset)
		} else {
			collected.meta["assets"].Omitted++
		}
	}
	flows, err := collectCursorDataset(ctx, source, options, collected, "flows", "/api/v1/flows", false, 6, func(item contracts.Flow) string { return item.ID })
	if err != nil {
		return err
	}
	for _, flow := range flows {
		if overlaps(flow.FirstSeen, flow.LastSeen, options.From, options.To) {
			collected.flows = append(collected.flows, flow)
		} else {
			collected.meta["flows"].Omitted++
		}
	}
	alerts, err := collectCursorDataset(ctx, source, options, collected, "alerts", "/api/v1/alerts", true, 2, func(item contracts.Alert) string { return item.ID })
	if err != nil {
		return err
	}
	for _, alert := range alerts {
		if overlaps(alert.FirstOccurrence, alert.LastOccurrence, options.From, options.To) {
			collected.alerts = append(collected.alerts, alert)
		} else {
			collected.meta["alerts"].Omitted++
		}
	}
	investigations, err := collectCursorDataset(ctx, source, options, collected, "investigations", "/api/v1/investigations", false, 1, func(item contracts.Investigation) string { return item.ID })
	if err != nil {
		return err
	}
	for _, investigation := range investigations {
		if overlaps(investigation.FirstSeen, investigation.LastSeen, options.From, options.To) {
			collected.investigations = append(collected.investigations, investigation)
		} else {
			collected.meta["investigations"].Omitted++
		}
	}
	if err := collectEvidence(ctx, source, options, collected); err != nil {
		return err
	}
	scans, err := collectCursorDataset(ctx, source, options, collected, "scans", "/api/v1/scans", true, 1, func(item contracts.ScanRun) string { return item.ID })
	if err != nil {
		return err
	}
	for _, scan := range scans {
		end := options.To
		if scan.FinishedAt != nil {
			end = *scan.FinishedAt
		}
		if overlaps(scan.StartedAt, end, options.From, options.To) {
			collected.scans = append(collected.scans, scan)
		} else {
			collected.meta["scans"].Omitted++
		}
	}
	return nil
}

func collectCursorDataset[T any](ctx context.Context, source Source, options Options, collected *collectedSource, name, endpoint string, shortPageRequired bool, recordWeight int, idOf func(T) string) ([]T, error) {
	meta := &collectionMeta{Name: name, Endpoint: endpoint}
	collected.meta[name] = meta
	if collected.budget.used >= collected.budget.maximum {
		reason := "global export record limit was reached before collecting " + name
		markPartial(meta, reason)
		return nil, acceptPartial(options, collected, reason, errRecordLimit)
	}
	items, err := fetchCursorPages(ctx, source, endpoint, meta, &collected.budget, idOf, shortPageRequired, recordWeight)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		reason := fmt.Sprintf("%s collection stopped after %d page(s)", name, meta.Pages)
		if errors.Is(err, errRecordLimit) {
			reason = fmt.Sprintf("global %d-record export limit was reached while collecting %s", options.MaxRecords, name)
		}
		markPartial(meta, reason)
		if partialErr := acceptPartial(options, collected, reason, err); partialErr != nil {
			return nil, partialErr
		}
		return items, nil
	}
	if !meta.Complete {
		if partialErr := acceptPartial(options, collected, meta.PartialReason, errors.New(meta.PartialReason)); partialErr != nil {
			return nil, partialErr
		}
	}
	return items, nil
}

func collectSensors(ctx context.Context, source Source, options Options, collected *collectedSource) error {
	meta := &collectionMeta{Name: "sensors", Endpoint: "/api/v1/sensors"}
	collected.meta["sensors"] = meta
	if collected.budget.used >= collected.budget.maximum {
		reason := "global export record limit was reached before collecting sensors"
		markPartial(meta, reason)
		return acceptPartial(options, collected, reason, errRecordLimit)
	}
	var response struct {
		Items []contracts.Sensor `json:"items"`
	}
	if err := source.GetJSON(ctx, "/api/v1/sensors", &response); err != nil {
		reason := "sensor collection failed before a complete bounded response was received"
		markPartial(meta, reason)
		return acceptPartial(options, collected, reason, err)
	}
	meta.Pages = 1
	overflow := 0
	if len(response.Items) > sourcePageLimit {
		overflow = len(response.Items) - sourcePageLimit
		response.Items = response.Items[:sourcePageLimit]
		meta.Omitted += overflow
	}
	seen := map[string]bool{}
	for index, sensor := range response.Items {
		if err := collected.budget.take(1); err != nil {
			meta.Omitted += len(response.Items) - index
			reason := fmt.Sprintf("global %d-record export limit was reached while collecting sensors", options.MaxRecords)
			markPartial(meta, reason)
			return acceptPartial(options, collected, reason, err)
		}
		if strings.TrimSpace(sensor.ID) == "" {
			return errors.New("sensors response contains a record without a stable ID")
		}
		if seen[sensor.ID] {
			return errors.New("sensors response contains a duplicate stable ID")
		}
		seen[sensor.ID] = true
		collected.sensors = append(collected.sensors, sensor)
	}
	if len(response.Items) == sourcePageLimit {
		reason := fmt.Sprintf("sensors returned its %d-record API cap without continuation support", sourcePageLimit)
		if overflow > 0 {
			reason = fmt.Sprintf("sensors exceeded its bounded %d-record response contract", sourcePageLimit)
		}
		markPartial(meta, reason)
		return acceptPartial(options, collected, reason, errors.New(reason))
	}
	meta.Complete = true
	return nil
}

func collectEvidence(ctx context.Context, source Source, options Options, collected *collectedSource) error {
	meta := &collectionMeta{Name: "investigation_evidence", Endpoint: "/api/v1/investigations/{id}/evidence", Complete: true}
	collected.meta["investigation_evidence"] = meta
	seen := map[string][]byte{}
	for _, investigation := range collected.investigations {
		if collected.budget.used >= collected.budget.maximum {
			reason := fmt.Sprintf("global %d-record export limit was reached while collecting investigation evidence", options.MaxRecords)
			markPartial(meta, reason)
			return acceptPartial(options, collected, reason, errRecordLimit)
		}
		local := &collectionMeta{Name: "investigation_evidence", Endpoint: meta.Endpoint}
		endpoint := "/api/v1/investigations/" + url.PathEscape(investigation.ID) + "/evidence"
		items, err := fetchCursorPages(ctx, source, endpoint, local, &collected.budget, func(item contracts.InvestigationEvidence) string { return item.ID }, false, 2)
		meta.Pages += local.Pages
		meta.Omitted += local.Omitted
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			reason := fmt.Sprintf("investigation evidence for one parent stopped after %d page(s)", local.Pages)
			if errors.Is(err, errRecordLimit) {
				reason = fmt.Sprintf("global %d-record export limit was reached while collecting investigation evidence", options.MaxRecords)
			}
			markPartial(meta, reason)
			if partialErr := acceptPartial(options, collected, reason, err); partialErr != nil {
				return partialErr
			}
		}
		for _, item := range items {
			encoded, encodeErr := json.Marshal(struct {
				InvestigationID string
				Evidence        contracts.InvestigationEvidence
			}{InvestigationID: investigation.ID, Evidence: item})
			if encodeErr != nil {
				return errors.New("compare investigation evidence duplicate")
			}
			if prior, exists := seen[item.ID]; exists {
				if string(prior) != string(encoded) {
					return errors.New("investigation evidence contains a conflicting duplicate stable ID")
				}
				continue
			}
			seen[item.ID] = encoded
			if inWindow(item.ObservedAt, options.From, options.To) {
				collected.evidence[investigation.ID] = append(collected.evidence[investigation.ID], item)
			} else {
				meta.Omitted++
			}
		}
		if err != nil && options.AllowPartial {
			break
		}
	}
	return nil
}

func acceptPartial(options Options, collected *collectedSource, reason string, sourceErr error) error {
	if !options.AllowPartial {
		return fmt.Errorf("export completeness cannot be established: %s: %w", reason, sourceErr)
	}
	if !contains(collected.partialReasons, reason) {
		collected.partialReasons = append(collected.partialReasons, reason)
	}
	if !contains(collected.warnings, reason) {
		collected.warnings = append(collected.warnings, reason)
	}
	return nil
}

func overlaps(start, end, from, to time.Time) bool {
	return start.Before(to) && !end.Before(from)
}

func inWindow(value, from, to time.Time) bool {
	return !value.Before(from) && value.Before(to)
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func sortedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
