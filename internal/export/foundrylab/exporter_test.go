package foundrylab

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/version"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type fixtureSource struct {
	mu        sync.Mutex
	responses map[string]any
	errors    map[string]error
	bytes     map[string][]byte
	calls     []string
	blockPath string
	blocked   chan struct{}
}

func (source *fixtureSource) GetJSON(ctx context.Context, path string, output any) error {
	source.mu.Lock()
	source.calls = append(source.calls, path)
	block := source.blockPath == path
	err := source.errors[path]
	value, exists := source.responses[path]
	source.mu.Unlock()
	if block {
		if source.blocked != nil {
			select {
			case source.blocked <- struct{}{}:
			default:
			}
		}
		<-ctx.Done()
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("fixture has no response for %s", path)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, output)
}

func (source *fixtureSource) GetBytes(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	source.mu.Lock()
	source.calls = append(source.calls, path)
	value, exists := source.bytes[path]
	source.mu.Unlock()
	if !exists {
		return nil, fmt.Errorf("fixture has no bytes for %s", path)
	}
	if int64(len(value)) > maximum {
		return nil, errors.New("fixture response is oversized")
	}
	return append([]byte(nil), value...), nil
}

func TestExportBuildsDeterministicPrivateReferentiallyClosedBundle(t *testing.T) {
	root := t.TempDir()
	key := fixtureKey()
	fixedNow := time.Date(2026, 8, 30, 16, 30, 0, 123456000, time.UTC)
	options := fixtureOptions(filepath.Join(root, "bundle-one"), key, fixedNow)
	report, err := Export(t.Context(), newCompleteFixtureSource(t), options)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Complete || report.PrivacyMode != PrivacyMode {
		t.Fatalf("unexpected report: %+v", report)
	}
	for name, want := range map[string]int{
		"export_snapshots":                1,
		"sensors":                         2,
		"assets":                          3,
		"flows":                           2,
		"alerts":                          1,
		"investigations":                  1,
		"investigation_evidence":          2,
		"scans":                           2,
		"domains":                         1,
		"sensor_observed_flow":            2,
		"asset_participated_in_flow":      2,
		"flow_attributed_to_domain":       1,
		"asset_has_alert":                 1,
		"investigation_contains_evidence": 2,
	} {
		if got := report.DatasetCounts[name]; got != want {
			t.Fatalf("count[%s]=%d want %d", name, got, want)
		}
	}
	if err := ValidateBundle(options.OutputDir); err != nil {
		t.Fatalf("validate exported bundle: %v", err)
	}

	contents := readBundleContents(t, options.OutputDir)
	canaries := []string{
		"192.168.1.42",
		"aa:bb:cc:dd:ee:ff",
		"living-room-appletv",
		"api.example-sensitive.test",
		"secret-session-token",
		"operator@example.test",
		"/private/path/example",
		"1:fixture-community-sensitive",
		"t13d1516h2_8daaf6152771_02713d6af862",
		hex.EncodeToString(key),
	}
	for _, canary := range canaries {
		if strings.Contains(contents, canary) {
			t.Fatalf("bundle exposed canary %q", canary)
		}
	}
	for _, forbiddenField := range []string{`"macs"`, `"ips"`, `"hostnames"`, `"user_label"`, `"why"`, `"recommendation"`, `"metadata"`, `"authorized_scope"`, `"actual_targets"`, `"effective_options"`, `"summary"`, `"requested_at"`, `"finding_count"`} {
		if strings.Contains(contents, forbiddenField) {
			t.Fatalf("bundle exposed forbidden source field %s", forbiddenField)
		}
	}
	assertPrivateModes(t, options.OutputDir)
	assertManifestSemantics(t, options.OutputDir, report.TotalBytes)
	assertFlowSemantics(t, options.OutputDir)

	secondOptions := options
	secondOptions.OutputDir = filepath.Join(root, "bundle-two")
	secondReport, err := Export(t.Context(), newCompleteFixtureSource(t), secondOptions)
	if err != nil {
		t.Fatal(err)
	}
	if secondReport.TotalBytes != report.TotalBytes {
		t.Fatalf("deterministic total bytes changed: %d != %d", secondReport.TotalBytes, report.TotalBytes)
	}
	if diff := compareBundleTrees(t, options.OutputDir, secondOptions.OutputDir); diff != "" {
		t.Fatalf("same key/source/options produced different bundle bytes: %s", diff)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") || strings.Contains(entry.Name(), ".previous-") {
			t.Fatalf("temporary bundle artifact remained: %s", entry.Name())
		}
	}
}

func TestCommittedSyntheticFixtureExportsPrivatelyAndValidates(t *testing.T) {
	if BundleSchemaVersion != "2.0.0" {
		t.Fatalf("bundle contract=%q want explicit breaking-contract version 2.0.0", BundleSchemaVersion)
	}
	fixturePath := committedFixturePath(t)
	fixture, err := LoadSyntheticFixture(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fixture.identity(), BundleSchemaVersion+"|") {
		t.Fatalf("synthetic fixture identity does not bind bundle schema: %q", fixture.identity())
	}
	from, to := fixture.Window()
	if got, want := from, time.Date(2026, 8, 23, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("fixture from=%s want %s", got, want)
	}
	if got, want := to, time.Date(2026, 8, 30, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("fixture to=%s want %s", got, want)
	}
	output := filepath.Join(t.TempDir(), "committed-fixture-bundle")
	key := fixtureKey()
	report, err := ExportSyntheticFixture(t.Context(), fixturePath, SyntheticOptions{OutputDir: output, PseudonymKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Complete {
		t.Fatalf("committed complete fixture produced a partial bundle: %+v", report)
	}
	for name, want := range map[string]int{
		"export_snapshots":                1,
		"sensors":                         2,
		"assets":                          3,
		"flows":                           4,
		"alerts":                          4,
		"investigations":                  2,
		"investigation_evidence":          5,
		"scans":                           2,
		"domains":                         2,
		"sensor_observed_flow":            4,
		"asset_participated_in_flow":      5,
		"flow_attributed_to_domain":       2,
		"asset_has_alert":                 4,
		"investigation_contains_evidence": 5,
	} {
		if got := report.DatasetCounts[name]; got != want {
			t.Fatalf("committed fixture count[%s]=%d want %d", name, got, want)
		}
	}
	t.Logf("committed synthetic fixture counts=%v total_bytes=%d", report.DatasetCounts, report.TotalBytes)
	if err := ValidateBundle(output); err != nil {
		t.Fatalf("validate committed-fixture bundle: %v", err)
	}
	manifest := readManifest(t, output)
	if report.SourceKind != SourceKindSyntheticFixture || manifest.SourceKind != SourceKindSyntheticFixture {
		t.Fatalf("synthetic source provenance report=%q manifest=%q", report.SourceKind, manifest.SourceKind)
	}
	if report.ExportTimeBasis != ExportTimeBasisFixtureUpper || manifest.ExportTimeBasis != ExportTimeBasisFixtureUpper {
		t.Fatalf("synthetic time basis report=%q manifest=%q", report.ExportTimeBasis, manifest.ExportTimeBasis)
	}
	logicalNow := formatTime(to)
	if manifest.CreatedAt != logicalNow || manifest.ExportStartedAt != logicalNow || manifest.ExportCompletedAt != logicalNow || manifest.RequestedTo != logicalNow {
		t.Fatalf("synthetic logical clock is inconsistent: created=%q started=%q completed=%q requested_to=%q", manifest.CreatedAt, manifest.ExportStartedAt, manifest.ExportCompletedAt, manifest.RequestedTo)
	}
	snapshots := readJSONLMaps(t, filepath.Join(output, "objects", "export_snapshots.jsonl"))
	if len(snapshots) != 1 || snapshots[0]["source_kind"] != SourceKindSyntheticFixture || snapshots[0]["export_time_basis"] != ExportTimeBasisFixtureUpper || snapshots[0]["created_at"] != logicalNow {
		t.Fatalf("synthetic Export Snapshot provenance=%v", snapshots)
	}
	readme, err := os.ReadFile(filepath.Join(output, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(readme, []byte("produced offline from\nan explicitly synthetic fixture")) || bytes.Contains(readme, []byte("produced through the\nauthenticated Overwatch REST API")) {
		t.Fatalf("synthetic README misstates provenance: %q", readme)
	}
	contents := readBundleContents(t, output)
	canaries := append(fixture.Canaries(), fixture.forbidden...)
	canaries = append(canaries, keyOutputRepresentations(key)...)
	for _, canary := range canaries {
		if strings.Contains(contents, canary) {
			t.Fatalf("committed fixture bundle exposed canary %q", canary)
		}
	}
	for _, forbiddenField := range []string{`"macs"`, `"ips"`, `"hostnames"`, `"user_label"`, `"why"`, `"recommendation"`, `"metadata"`, `"authorized_scope"`, `"actual_targets"`, `"effective_options"`, `"summary"`, `"requested_at"`, `"finding_count"`} {
		if strings.Contains(contents, forbiddenField) {
			t.Fatalf("committed fixture bundle exposed forbidden source field %s", forbiddenField)
		}
	}
	assertPrivateModes(t, output)

	secondOutput := filepath.Join(t.TempDir(), "committed-fixture-bundle")
	secondReport, err := ExportSyntheticFixture(t.Context(), fixturePath, SyntheticOptions{OutputDir: secondOutput, PseudonymKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if secondReport.ExportID != report.ExportID || secondReport.TotalBytes != report.TotalBytes {
		t.Fatalf("fixture export is not reproducible: first=%+v second=%+v", report, secondReport)
	}
	if diff := compareBundleTrees(t, output, secondOutput); diff != "" {
		t.Fatalf("same fixture and key produced different bundle bytes: %s", diff)
	}
}

func TestLegacyBundleVersionIsRejectedWithRegenerationGuidance(t *testing.T) {
	output := filepath.Join(t.TempDir(), "bundle")
	if _, err := ExportSyntheticFixture(t.Context(), committedFixturePath(t), SyntheticOptions{OutputDir: output, PseudonymKey: fixtureKey()}); err != nil {
		t.Fatal(err)
	}
	manifest := readManifest(t, output)
	manifest.BundleSchemaVersion = "1.0.0"
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(output, "manifest.json"), append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	err = ValidateBundle(output)
	if err == nil || !strings.Contains(err.Error(), "unsupported bundle schema version") || !strings.Contains(err.Error(), "regenerate") {
		t.Fatalf("legacy bundle error=%v", err)
	}
}

func TestManifestRejectsUnsupportedPseudonymAlgorithm(t *testing.T) {
	output := filepath.Join(t.TempDir(), "bundle")
	if _, err := ExportSyntheticFixture(t.Context(), committedFixturePath(t), SyntheticOptions{OutputDir: output, PseudonymKey: fixtureKey()}); err != nil {
		t.Fatal(err)
	}
	manifest := readManifest(t, output)
	manifest.PseudonymAlgorithm = "SHA-256"
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(output, "manifest.json"), append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	err = ValidateBundle(output)
	if err == nil || !strings.Contains(err.Error(), "pseudonym algorithm") {
		t.Fatalf("unsupported pseudonym algorithm error=%v", err)
	}
}

func TestManifestRequiresEveryObjectAndLinkOutput(t *testing.T) {
	output := filepath.Join(t.TempDir(), "bundle")
	if _, err := ExportSyntheticFixture(t.Context(), committedFixturePath(t), SyntheticOptions{OutputDir: output, PseudonymKey: fixtureKey()}); err != nil {
		t.Fatal(err)
	}
	original := readManifest(t, output)
	tests := []struct {
		name   string
		remove string
	}{
		{name: "Export Snapshot", remove: "export_snapshots"},
		{name: "ordinary object", remove: "assets"},
		{name: "relationship", remove: "asset_has_alert"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := original
			manifest.Datasets = append([]DatasetEntry(nil), original.Datasets...)
			manifest.Links = append([]LinkEntry(nil), original.Links...)
			manifest.Datasets = removeDatasetEntry(manifest.Datasets, test.remove)
			manifest.Links = removeLinkEntry(manifest.Links, test.remove)
			if _, err := validateManifestOutputs(manifest); err == nil || !strings.Contains(err.Error(), "omits required output "+test.remove) {
				t.Fatalf("missing %s error=%v", test.remove, err)
			}
		})
	}
}

func removeDatasetEntry(entries []DatasetEntry, name string) []DatasetEntry {
	result := entries[:0]
	for _, entry := range entries {
		if entry.Name != name {
			result = append(result, entry)
		}
	}
	return result
}

func removeLinkEntry(entries []LinkEntry, name string) []LinkEntry {
	result := entries[:0]
	for _, entry := range entries {
		if entry.Name != name {
			result = append(result, entry)
		}
	}
	return result
}

func TestSourceAndExportTimeBasisCombinationsAreFixed(t *testing.T) {
	lower := "2026-08-23T00:00:00Z"
	upper := "2026-08-30T00:00:00Z"
	base := Manifest{
		CreatedAt: upper, ExportStartedAt: upper, ExportCompletedAt: upper,
		RequestedFrom: lower, RequestedTo: upper, EffectiveFrom: lower, EffectiveTo: upper,
	}
	tests := []struct {
		name   string
		source string
		basis  string
		start  string
		ok     bool
	}{
		{name: "live wall clock", source: SourceKindAuthenticatedREST, basis: ExportTimeBasisWallClock, start: upper, ok: true},
		{name: "synthetic fixture clock", source: SourceKindSyntheticFixture, basis: ExportTimeBasisFixtureUpper, start: upper, ok: true},
		{name: "live cannot claim fixture clock", source: SourceKindAuthenticatedREST, basis: ExportTimeBasisFixtureUpper, start: upper},
		{name: "synthetic cannot claim wall clock", source: SourceKindSyntheticFixture, basis: ExportTimeBasisWallClock, start: upper},
		{name: "synthetic logical clock cannot drift", source: SourceKindSyntheticFixture, basis: ExportTimeBasisFixtureUpper, start: "2026-08-29T23:59:59Z"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := base
			manifest.SourceKind = test.source
			manifest.ExportTimeBasis = test.basis
			manifest.ExportStartedAt = test.start
			err := validateManifestProvenance(manifest)
			if (err == nil) != test.ok {
				t.Fatalf("error=%v want ok=%v", err, test.ok)
			}
		})
	}
}

func TestManifestPhaseOneWindowIsOrderedAndExact(t *testing.T) {
	base := Manifest{
		SourceKind:        SourceKindAuthenticatedREST,
		ExportTimeBasis:   ExportTimeBasisWallClock,
		CreatedAt:         "2026-08-30T16:30:00Z",
		ExportStartedAt:   "2026-08-30T16:29:00Z",
		ExportCompletedAt: "2026-08-30T16:30:00Z",
		RequestedFrom:     "2026-08-23T00:00:00Z",
		RequestedTo:       "2026-08-30T00:00:00Z",
		EffectiveFrom:     "2026-08-23T00:00:00Z",
		EffectiveTo:       "2026-08-30T00:00:00Z",
	}
	if err := validateManifestProvenance(base); err != nil {
		t.Fatalf("valid Phase 1 window: %v", err)
	}
	tests := []struct {
		name    string
		mutate  func(*Manifest)
		message string
	}{
		{
			name: "empty requested interval",
			mutate: func(manifest *Manifest) {
				manifest.RequestedFrom = manifest.RequestedTo
			},
			message: "requested interval",
		},
		{
			name: "reversed requested interval",
			mutate: func(manifest *Manifest) {
				manifest.RequestedFrom = "2026-08-31T00:00:00Z"
			},
			message: "requested interval",
		},
		{
			name: "different effective lower bound",
			mutate: func(manifest *Manifest) {
				manifest.EffectiveFrom = "2026-08-24T00:00:00Z"
			},
			message: "effective interval",
		},
		{
			name: "different effective upper bound",
			mutate: func(manifest *Manifest) {
				manifest.EffectiveTo = "2026-08-29T00:00:00Z"
			},
			message: "effective interval",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := base
			test.mutate(&manifest)
			err := validateManifestProvenance(manifest)
			if err == nil || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("window error=%v want message containing %q", err, test.message)
			}
		})
	}
}

func TestLiveExportSnapshotCreatedAtMatchesManifestStart(t *testing.T) {
	fixedNow := time.Date(2026, 8, 30, 16, 30, 0, 123456000, time.UTC)
	options := fixtureOptions(filepath.Join(t.TempDir(), "bundle"), fixtureKey(), fixedNow)
	if _, err := Export(t.Context(), newCompleteFixtureSource(t), options); err != nil {
		t.Fatal(err)
	}
	manifest := readManifest(t, options.OutputDir)
	definition, ok := schemaDefinition("export_snapshots")
	if !ok {
		t.Fatal("export_snapshots schema definition is missing")
	}
	_, _, records, err := validateJSONLObjectFile(t.Context(), options.OutputDir, manifest.ExportID, "export_snapshots", definition.Path, definition.SchemaPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateExportSnapshotProvenance(manifest, records); err != nil {
		t.Fatalf("valid live Export Snapshot: %v", err)
	}
	records[0]["created_at"] = formatTime(fixedNow.Add(-time.Second))
	err = validateExportSnapshotProvenance(manifest, records)
	if err == nil || !strings.Contains(err.Error(), "created_at") || !strings.Contains(err.Error(), "export_started_at") {
		t.Fatalf("live Export Snapshot timestamp mismatch error=%v", err)
	}
}

func TestSyntheticExportIdentityBindsExactBoundedFixtureBytes(t *testing.T) {
	originalPath := committedFixturePath(t)
	original, err := os.ReadFile(originalPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(original, &document); err != nil {
		t.Fatal(err)
	}
	document["notice"] = document["notice"].(string) + " Content-identity regression variant."
	mutated, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	mutated = append(mutated, '\n')
	mutatedPath := filepath.Join(t.TempDir(), "synthetic-source-api.json")
	if err := os.WriteFile(mutatedPath, mutated, 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	first, err := ExportSyntheticFixture(t.Context(), originalPath, SyntheticOptions{
		OutputDir: filepath.Join(root, "original"), PseudonymKey: fixtureKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := ExportSyntheticFixture(t.Context(), mutatedPath, SyntheticOptions{
		OutputDir: filepath.Join(root, "mutated"), PseudonymKey: fixtureKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ExportID == second.ExportID {
		t.Fatalf("content-distinct fixtures shared export ID %q", first.ExportID)
	}
}

func TestExportRejectsUnrecognizedSourceProvenance(t *testing.T) {
	options := fixtureOptions(filepath.Join(t.TempDir(), "bundle"), fixtureKey(), time.Date(2026, 8, 30, 18, 30, 0, 0, time.UTC))
	options.sourceKind = "caller_asserted_source"
	_, err := Export(t.Context(), newCompleteFixtureSource(t), options)
	if err == nil || !strings.Contains(err.Error(), "source kind is invalid") {
		t.Fatalf("error=%v want source-kind validation failure", err)
	}
}

func TestSyntheticFixtureInsideForcedOutputRejectedThroughSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	destination := filepath.Join(root, "bundle")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	fixtureBytes, err := os.ReadFile(committedFixturePath(t))
	if err != nil {
		t.Fatal(err)
	}
	fixturePath := filepath.Join(destination, "synthetic-source-api.json")
	if err := os.WriteFile(fixturePath, fixtureBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "fixture-parent-alias")
	if err := os.Symlink(destination, alias); err != nil {
		t.Fatal(err)
	}
	aliasedFixture := filepath.Join(alias, filepath.Base(fixturePath))

	_, err = ExportSyntheticFixture(t.Context(), aliasedFixture, SyntheticOptions{
		OutputDir: destination, PseudonymKey: fixtureKey(), Force: true,
	})
	if err == nil || !strings.Contains(err.Error(), "must not be inside") {
		t.Fatalf("error=%v want symlink-aware containment refusal", err)
	}
	remaining, readErr := os.ReadFile(fixturePath)
	if readErr != nil || !bytes.Equal(remaining, fixtureBytes) {
		t.Fatalf("forced output changed contained fixture: error=%v", readErr)
	}
}

func TestSyntheticFixtureInsideCaseAliasedForcedOutputIsPreserved(t *testing.T) {
	root := t.TempDir()
	destination := filepath.Join(root, "CaseBundle")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "casebundle")
	destinationInfo, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	aliasInfo, err := os.Stat(alias)
	if err != nil || !os.SameFile(destinationInfo, aliasInfo) {
		t.Skip("filesystem does not expose case-insensitive aliases")
	}
	fixtureBytes, err := os.ReadFile(committedFixturePath(t))
	if err != nil {
		t.Fatal(err)
	}
	fixturePath := filepath.Join(destination, "synthetic-source-api.json")
	if err := os.WriteFile(fixturePath, fixtureBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = ExportSyntheticFixture(t.Context(), fixturePath, SyntheticOptions{
		OutputDir: alias, PseudonymKey: fixtureKey(), Force: true,
	})
	if err == nil || !strings.Contains(err.Error(), "must not be inside") {
		t.Fatalf("error=%v want case-aware containment refusal", err)
	}
	remaining, readErr := os.ReadFile(fixturePath)
	if readErr != nil || !bytes.Equal(remaining, fixtureBytes) {
		t.Fatalf("case-aliased forced output changed fixture: error=%v", readErr)
	}
}

func TestSyntheticFixturePrivacyFailurePreservesPriorDestination(t *testing.T) {
	fixturePath := committedFixturePath(t)
	encoded, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	document["canaries_that_must_not_appear_in_generated_bundle"] = []string{"strict"}
	mutated, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	mutatedPath := filepath.Join(t.TempDir(), "synthetic-source-api.json")
	if err := os.WriteFile(mutatedPath, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	destination := filepath.Join(root, "existing-bundle")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(destination, "sentinel")
	if err := os.WriteFile(sentinel, []byte("preserve me"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ExportSyntheticFixture(t.Context(), mutatedPath, SyntheticOptions{OutputDir: destination, PseudonymKey: fixtureKey(), Force: true})
	if err == nil || !strings.Contains(err.Error(), "privacy canary") {
		t.Fatalf("error=%v want staged privacy-canary failure", err)
	}
	contents, readErr := os.ReadFile(sentinel)
	if readErr != nil || string(contents) != "preserve me" {
		t.Fatalf("prior destination changed after staged privacy failure: contents=%q error=%v", contents, readErr)
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") || strings.Contains(entry.Name(), ".previous-") {
			t.Fatalf("staging artifact remained after privacy failure: %s", entry.Name())
		}
	}
}

func TestSyntheticFixtureResponseReturnsDefensiveCopy(t *testing.T) {
	fixture, err := LoadSyntheticFixture(committedFixturePath(t))
	if err != nil {
		t.Fatal(err)
	}
	contentType, body, ok := fixture.Response("/api/v1/version")
	if !ok || contentType != "application/json" || !json.Valid(body) {
		t.Fatalf("response ok=%t content_type=%q body=%q", ok, contentType, body)
	}
	body[0] = 'x'
	_, second, ok := fixture.Response("/api/v1/version")
	if !ok || !json.Valid(second) {
		t.Fatal("caller mutation changed stored fixture response")
	}
	if _, _, ok := fixture.Response("/api/v1/missing"); ok {
		t.Fatal("fixture returned a response for an undeclared path")
	}
}

func TestExportCollapsesSameAssetFlowEndpointsIntoOneRelationship(t *testing.T) {
	source := newCompleteFixtureSource(t)
	flowPath, _ := pagePath("/api/v1/flows", "")
	flowPage := source.responses[flowPath].(contracts.Page[contracts.Flow])
	flowPage.Items[0].Responder.AssetID = flowPage.Items[0].Initiator.AssetID
	flowPage.Items[0].Responder.Local = true
	source.responses[flowPath] = flowPage

	output := filepath.Join(t.TempDir(), "bundle")
	options := fixtureOptions(output, fixtureKey(), time.Date(2026, 8, 30, 18, 30, 0, 0, time.UTC))
	report, err := Export(t.Context(), source, options)
	if err != nil {
		t.Fatal(err)
	}
	if got := report.DatasetCounts["asset_participated_in_flow"]; got != 2 {
		t.Fatalf("asset participation links=%d want 2 unique Asset-to-Flow pairs", got)
	}

	flows := readJSONLMaps(t, filepath.Join(output, "objects", "flows.jsonl"))
	links := readJSONLMaps(t, filepath.Join(output, "links", "asset_participated_in_flow.jsonl"))
	for _, flow := range flows {
		initiatorID, initiatorOK := flow["initiator_asset_id"].(string)
		responderID, responderOK := flow["responder_asset_id"].(string)
		if !initiatorOK || !responderOK || initiatorID != responderID {
			continue
		}
		matching := 0
		for _, link := range links {
			if link["source_object_id"] == initiatorID && link["target_object_id"] == flow["id"] {
				matching++
				if link["participation_role"] != "both" {
					t.Fatalf("collapsed relationship role=%v want both", link["participation_role"])
				}
			}
		}
		if matching != 1 {
			t.Fatalf("same-asset flow has %d matching relationships want 1", matching)
		}
		if err := ValidateBundle(output); err != nil {
			t.Fatalf("validate same-asset bundle: %v", err)
		}
		return
	}
	t.Fatal("fixture did not produce a flow with the same asset on both endpoints")
}

func TestExportFailsClosedOnPaginationAndCanEmitExplicitPartialBundle(t *testing.T) {
	tests := []struct {
		name      string
		mutate    func(*fixtureSource)
		wantError string
	}{
		{
			name: "repeated cursor",
			mutate: func(source *fixtureSource) {
				first, second := assetFixturePaths()
				page := source.responses[second].(contracts.Page[contracts.Asset])
				page.NextCursor = cursorFixture("assets-page-2")
				source.responses[second] = page
				_ = first
			},
			wantError: "repeated pagination cursor",
		},
		{
			name: "malformed cursor",
			mutate: func(source *fixtureSource) {
				first, _ := assetFixturePaths()
				page := source.responses[first].(contracts.Page[contracts.Asset])
				page.NextCursor = "***not-a-cursor***"
				source.responses[first] = page
			},
			wantError: "malformed pagination state",
		},
		{
			name: "later page failure",
			mutate: func(source *fixtureSource) {
				_, second := assetFixturePaths()
				source.errors[second] = errors.New("synthetic page outage")
			},
			wantError: "completeness cannot be established",
		},
		{
			name: "conflicting duplicate",
			mutate: func(source *fixtureSource) {
				first, second := assetFixturePaths()
				firstPage := source.responses[first].(contracts.Page[contracts.Asset])
				secondPage := source.responses[second].(contracts.Page[contracts.Asset])
				duplicate := firstPage.Items[0]
				duplicate.Role = "server"
				secondPage.Items = append(secondPage.Items, duplicate)
				source.responses[second] = secondPage
			},
			wantError: "conflicting duplicate",
		},
		{
			name: "conflicting duplicate evidence fields",
			mutate: func(source *fixtureSource) {
				firstPath, _ := pagePath("/api/v1/investigations/investigation-1/evidence", "")
				secondPath, _ := pagePath("/api/v1/investigations/investigation-1/evidence", cursorFixture("evidence-page-2"))
				firstPage := source.responses[firstPath].(contracts.Page[contracts.InvestigationEvidence])
				secondPage := source.responses[secondPath].(contracts.Page[contracts.InvestigationEvidence])
				conflict := firstPage.Items[0]
				conflict.Source = "pcap:secret-session-token"
				conflict.Confidence = 0.1
				secondPage.Items = []contracts.InvestigationEvidence{conflict}
				source.responses[secondPath] = secondPage
			},
			wantError: "conflicting duplicate",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			source := newCompleteFixtureSource(t)
			test.mutate(source)
			output := filepath.Join(t.TempDir(), "bundle")
			options := fixtureOptions(output, fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
			_, err := Export(t.Context(), source, options)
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("error=%v want containing %q", err, test.wantError)
			}
			if _, statErr := os.Lstat(output); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("failed export left destination: %v", statErr)
			}
		})
	}

	source := newCompleteFixtureSource(t)
	_, second := assetFixturePaths()
	source.errors[second] = errors.New("synthetic page outage")
	partialOutput := filepath.Join(t.TempDir(), "partial-bundle")
	options := fixtureOptions(partialOutput, fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	options.AllowPartial = true
	report, err := Export(t.Context(), source, options)
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete {
		t.Fatal("partial source failure produced a complete report")
	}
	manifest := readManifest(t, partialOutput)
	if manifest.Complete || len(manifest.PartialReasons) == 0 {
		t.Fatalf("partial manifest lacks unmistakable incompleteness: %+v", manifest)
	}
}

func TestExportRecordCapFailsClosedOrProducesBoundedExplicitPartial(t *testing.T) {
	root := t.TempDir()
	options := fixtureOptions(filepath.Join(root, "default-failure"), fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	options.MaxRecords = 3
	_, err := Export(t.Context(), newCompleteFixtureSource(t), options)
	if err == nil || !strings.Contains(err.Error(), "record limit") {
		t.Fatalf("error=%v want record-limit failure", err)
	}
	if _, statErr := os.Lstat(options.OutputDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("record-limit failure left output: %v", statErr)
	}

	options.OutputDir = filepath.Join(root, "explicit-partial")
	options.AllowPartial = true
	report, err := Export(t.Context(), newCompleteFixtureSource(t), options)
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete {
		t.Fatal("record-cap exhaustion produced a complete report")
	}
	totalRows := 0
	for _, count := range report.DatasetCounts {
		totalRows += count
	}
	if totalRows > options.MaxRecords {
		t.Fatalf("partial bundle emitted %d rows above cap %d", totalRows, options.MaxRecords)
	}
	manifest := readManifest(t, options.OutputDir)
	for _, dataset := range manifest.Datasets {
		if (dataset.Name == "investigation_evidence" || dataset.Name == "domains") && (dataset.Complete || dataset.PartialReason == "") {
			t.Fatalf("derived dataset %s overstates completeness: %+v", dataset.Name, dataset)
		}
	}
	for _, link := range manifest.Links {
		if link.Complete || link.PartialReason == "" {
			t.Fatalf("derived link %s overstates completeness: %+v", link.Name, link)
		}
	}
	if err := ValidateBundle(options.OutputDir); err != nil {
		t.Fatal(err)
	}
}

func TestExportMakesOutOfWindowRelationshipClosureExplicit(t *testing.T) {
	source := newCompleteFixtureSource(t)
	asset := source.responses["/api/v1/assets/asset-3"].(contracts.Asset)
	asset.FirstSeen = time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	asset.LastSeen = time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC)
	source.responses["/api/v1/assets/asset-3"] = asset
	output := filepath.Join(t.TempDir(), "bundle")
	options := fixtureOptions(output, fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	report, err := Export(t.Context(), source, options)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Complete {
		t.Fatalf("successful relationship closure became partial: %+v", report)
	}
	warnings := strings.Join(report.Warnings, "\n")
	if !strings.Contains(warnings, "outside the requested interval") || !strings.Contains(warnings, "only to close relationships") {
		t.Fatalf("out-of-window closure warning missing: %q", warnings)
	}
	manifest := readManifest(t, output)
	var assets DatasetEntry
	for _, dataset := range manifest.Datasets {
		if dataset.Name == "assets" {
			assets = dataset
		}
	}
	if !strings.Contains(assets.ProjectionNotice, "did not overlap the requested interval") {
		t.Fatalf("asset closure projection notice missing: %+v", assets)
	}
}

func TestExportTreatsUnpagedCapAsIncomplete(t *testing.T) {
	source := newCompleteFixtureSource(t)
	alerts := make([]contracts.Alert, sourcePageLimit)
	for index := range alerts {
		alerts[index] = contracts.Alert{
			ID:              fmt.Sprintf("alert-%03d", index),
			RuleID:          "network.synthetic",
			Severity:        "low",
			Status:          "open",
			FirstOccurrence: time.Date(2026, 8, 25, 0, 0, index, 0, time.UTC),
			LastOccurrence:  time.Date(2026, 8, 25, 0, 0, index, 0, time.UTC),
		}
	}
	path, _ := pagePath("/api/v1/alerts", "")
	source.responses[path] = contracts.Page[contracts.Alert]{Items: alerts}
	options := fixtureOptions(filepath.Join(t.TempDir(), "bundle"), fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	_, err := Export(t.Context(), source, options)
	if err == nil || !strings.Contains(err.Error(), "API cap without a continuation cursor") {
		t.Fatalf("error=%v want API cap failure", err)
	}
	options.AllowPartial = true
	report, err := Export(t.Context(), source, options)
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete {
		t.Fatal("capped alert page produced complete bundle")
	}
}

func TestExportCancellationAndOutputLimitRemoveIncompleteStaging(t *testing.T) {
	root := t.TempDir()
	options := fixtureOptions(filepath.Join(root, "cancelled"), fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	source := newCompleteFixtureSource(t)
	firstAssets, _ := assetFixturePaths()
	source.blockPath = firstAssets
	source.blocked = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		_, err := Export(ctx, source, options)
		result <- err
	}()
	select {
	case <-source.blocked:
		cancel()
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("export did not reach the blocked pagination request")
	}
	var err error
	select {
	case err = <-result:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled pagination did not stop")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error=%v want cancellation", err)
	}
	if _, statErr := os.Lstat(options.OutputDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cancelled export left destination: %v", statErr)
	}

	limitOptions := fixtureOptions(filepath.Join(root, "oversized"), fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	limitOptions.MaxBytes = 256
	_, err = Export(t.Context(), newCompleteFixtureSource(t), limitOptions)
	if err == nil || !strings.Contains(err.Error(), "byte output limit") {
		t.Fatalf("error=%v want byte limit", err)
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") || entry.Name() == "oversized" {
			t.Fatalf("failed bounded export left artifact %s", entry.Name())
		}
	}
}

func TestExportProtectsExistingDestinationAndForceReplacesAtomically(t *testing.T) {
	root := t.TempDir()
	destination := filepath.Join(root, "bundle")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(destination, "keep.txt")
	if err := os.WriteFile(marker, []byte("operator data"), 0o600); err != nil {
		t.Fatal(err)
	}
	options := fixtureOptions(destination, fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	_, err := Export(t.Context(), newCompleteFixtureSource(t), options)
	if err == nil || !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("error=%v want non-empty protection", err)
	}
	if data, readErr := os.ReadFile(marker); readErr != nil || string(data) != "operator data" {
		t.Fatalf("protected destination changed: %q %v", data, readErr)
	}
	options.Force = true
	if _, err := Export(t.Context(), newCompleteFixtureSource(t), options); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("forced replacement retained old marker: %v", err)
	}
	if err := ValidateBundle(destination); err != nil {
		t.Fatal(err)
	}
}

func TestValidateBundleDetectsChecksumAndDanglingLinkFailures(t *testing.T) {
	output := filepath.Join(t.TempDir(), "bundle")
	options := fixtureOptions(output, fixtureKey(), time.Date(2026, 8, 30, 17, 0, 0, 0, time.UTC))
	if _, err := Export(t.Context(), newCompleteFixtureSource(t), options); err != nil {
		t.Fatal(err)
	}
	flowPath := filepath.Join(output, "objects", "flows.jsonl")
	file, err := os.OpenFile(flowPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("{}\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBundle(output); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("validation error=%v want checksum mismatch", err)
	}

	exportID := strings.Repeat("e", 64)
	exportID = "export:" + exportID
	assetID := "asset:" + strings.Repeat("a", 64)
	flowID := "flow:" + strings.Repeat("f", 64)
	linkID := "link:" + strings.Repeat("1", 64)
	base := recordBase{SchemaVersion: BundleSchemaVersion, ExportID: exportID}
	built := builtBundleFromFiles([]outputFile{
		objectOutput("assets", "/api/v1/assets", []AssetRecord{{
			recordBase:   recordBase{SchemaVersion: base.SchemaVersion, ExportID: base.ExportID, SourceRecordID: assetID},
			ID:           assetID,
			DisplayToken: "asset-label:" + strings.Repeat("d", 64),
			Role:         "test",
			FirstSeen:    "2026-08-23T00:00:00Z",
			LastSeen:     "2026-08-23T00:00:01Z",
		}}, AssetRecord{}, collectionMeta{Name: "assets", Complete: true}),
		objectOutput("flows", "/api/v1/flows", []FlowRecord{}, FlowRecord{}, collectionMeta{Name: "flows", Complete: true}),
		linkOutput("asset_participated_in_flow", []AssetParticipatedInFlowLink{{linkBase: linkBase{recordBase: recordBase{SchemaVersion: base.SchemaVersion, ExportID: base.ExportID, SourceRecordID: linkID}, ID: linkID, SourceObjectID: assetID, TargetObjectID: flowID}}}, AssetParticipatedInFlowLink{}, collectionMeta{Name: "asset_participated_in_flow", Complete: true}),
	})
	if err := validateBuiltRecords(exportID, built); err == nil || !strings.Contains(err.Error(), "dangling") {
		t.Fatalf("validation error=%v want dangling relationship", err)
	}
}

func TestStrictSchemaValidationRejectsSelfAuthorizedFieldsRawTokensAndWrongTypes(t *testing.T) {
	root := t.TempDir()
	for _, directory := range []string{"objects", "schemas"} {
		if err := os.Mkdir(filepath.Join(root, directory), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	definition, exists := schemaDefinition("assets")
	if !exists {
		t.Fatal("assets schema definition missing")
	}
	schemaBytes, err := marshalSchema("assets", definition.Record)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		t.Fatal(err)
	}
	properties := schema["properties"].(map[string]any)
	properties["raw_ip"] = map[string]any{"type": "string"}
	tampered, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tampered = append(tampered, '\n')
	schemaPath := filepath.Join(root, filepath.FromSlash(definition.SchemaPath))
	if err := os.WriteFile(schemaPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := validateJSONL(t.Context(), root, "export:"+strings.Repeat("e", 64), "assets", definition.Path, definition.SchemaPath, false, false); err == nil || !strings.Contains(err.Error(), "strict generated schema") {
		t.Fatalf("tampered allowlist validation error=%v", err)
	}

	if err := os.WriteFile(schemaPath, schemaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	exportID := "export:" + strings.Repeat("e", 64)
	assetID := "asset:" + strings.Repeat("a", 64)
	record := AssetRecord{
		recordBase:   recordBase{SchemaVersion: BundleSchemaVersion, ExportID: exportID, SourceRecordID: assetID},
		ID:           assetID,
		DisplayToken: "192.168.1.42",
		Role:         "test",
		FirstSeen:    "2026-08-23T00:00:00.000000Z",
		LastSeen:     "2026-08-23T00:00:01.000000Z",
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	objectPath := filepath.Join(root, filepath.FromSlash(definition.Path))
	if err := os.WriteFile(objectPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := validateJSONL(t.Context(), root, exportID, "assets", definition.Path, definition.SchemaPath, false, false); err == nil || !strings.Contains(err.Error(), "strict pseudonym") {
		t.Fatalf("raw token validation error=%v", err)
	}

	var generic map[string]any
	if err := json.Unmarshal(encoded, &generic); err != nil {
		t.Fatal(err)
	}
	generic["display_token"] = "asset-label:" + strings.Repeat("d", 64)
	generic["service_count"] = "not-an-integer"
	encoded, err = json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(objectPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := validateJSONL(t.Context(), root, exportID, "assets", definition.Path, definition.SchemaPath, false, false); err == nil || !strings.Contains(err.Error(), "not an integer") {
		t.Fatalf("wrong type validation error=%v", err)
	}
}

func TestExportRejectsBroadDestructiveOutputTargets(t *testing.T) {
	targets := []string{string(os.PathSeparator), ".", os.TempDir()}
	if home, err := os.UserHomeDir(); err == nil {
		targets = append(targets, home)
	}
	for _, target := range targets {
		t.Run(strings.ReplaceAll(target, string(os.PathSeparator), "_"), func(t *testing.T) {
			if _, err := safeOutputDirectory(target); err == nil {
				t.Fatalf("broad output target %q was accepted", target)
			}
		})
	}
}

func TestExportRejectsFilesystemAliasesOfCurrentWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	workingDirectory := filepath.Join(root, "CaseWorkingDirectory")
	if err := os.Mkdir(workingDirectory, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("symlink", func(t *testing.T) {
		alias := filepath.Join(root, "working-directory-link")
		if err := os.Symlink(workingDirectory, alias); err != nil {
			t.Fatal(err)
		}
		t.Chdir(workingDirectory)
		if _, err := safeOutputDirectory(alias); err == nil || !strings.Contains(err.Error(), "current working directory") {
			t.Fatalf("symlink alias of current working directory was accepted: %v", err)
		}
		if output, err := safeOutputDirectory(filepath.Join(alias, "new-bundle")); err != nil || output == "" {
			t.Fatalf("absent child output through symlink was rejected: output=%q error=%v", output, err)
		}
	})

	t.Run("case insensitive", func(t *testing.T) {
		alias := filepath.Join(root, "caseworkingdirectory")
		workingInfo, err := os.Stat(workingDirectory)
		if err != nil {
			t.Fatal(err)
		}
		aliasInfo, err := os.Stat(alias)
		if err != nil || !os.SameFile(workingInfo, aliasInfo) {
			t.Skip("filesystem does not expose case-insensitive aliases")
		}
		t.Chdir(workingDirectory)
		if _, err := safeOutputDirectory(alias); err == nil || !strings.Contains(err.Error(), "current working directory") {
			t.Fatalf("case alias of current working directory was accepted: %v", err)
		}
		if output, err := safeOutputDirectory(filepath.Join(alias, "new-bundle")); err != nil || output == "" {
			t.Fatalf("absent child output through case alias was rejected: output=%q error=%v", output, err)
		}
	})
}

func TestExportRejectsAncestorOfCurrentWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	ancestor := filepath.Join(root, "projects")
	workingDirectory := filepath.Join(ancestor, "overwatch")
	sibling := filepath.Join(ancestor, "sibling-project")
	if err := os.MkdirAll(workingDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(sibling, "must-survive")
	if err := os.WriteFile(marker, []byte("preserved"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workingDirectory)

	if _, err := safeOutputDirectory(ancestor); err == nil || !strings.Contains(err.Error(), "current working directory") {
		t.Fatalf("ancestor output was accepted: %v", err)
	}
	if contents, err := os.ReadFile(marker); err != nil || string(contents) != "preserved" {
		t.Fatalf("ancestor rejection changed sibling marker: contents=%q error=%v", contents, err)
	}
	if output, err := safeOutputDirectory(filepath.Join(workingDirectory, "output", "foundry-bundle")); err != nil || output == "" {
		t.Fatalf("safe descendant bundle was rejected: output=%q error=%v", output, err)
	}
}

func TestFormattedTimestampsSortChronologicallyAtFixedPrecision(t *testing.T) {
	earlier := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	later := earlier.Add(500 * time.Millisecond)
	if gotEarlier, gotLater := formatTime(earlier), formatTime(later); gotEarlier >= gotLater || len(gotEarlier) != len(gotLater) {
		t.Fatalf("fixed timestamps do not sort chronologically: %q %q", gotEarlier, gotLater)
	}
}

func newCompleteFixtureSource(t *testing.T) *fixtureSource {
	t.Helper()
	from := time.Date(2026, 8, 23, 0, 0, 0, 0, time.UTC)
	middle := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	later := time.Date(2026, 8, 28, 18, 0, 0, 0, time.UTC)
	finished := later.Add(time.Hour)
	expires := later.Add(5 * time.Minute)
	heartbeat := later.Add(time.Minute)
	delivered := later
	assetOne := contracts.Asset{
		ID: "asset-1", DisplayName: "living-room-appletv", UserLabel: "operator@example.test", Role: "television", IdentityConfidence: 0.95,
		FirstSeen: from, LastSeen: later, MACs: []string{"aa:bb:cc:dd:ee:ff"}, IPs: []string{"192.168.1.42"}, Hostnames: []string{"living-room-appletv"},
		Services: []contracts.Service{{Port: 7000, Protocol: "tcp", Name: "airplay", Product: "secret-session-token", Version: "/private/path/example"}},
	}
	assetTwo := contracts.Asset{ID: "asset-2", DisplayName: "operator@example.test", Role: "workstation", IdentityConfidence: 0.45, FirstSeen: middle, LastSeen: later}
	assetThree := contracts.Asset{ID: "asset-3", DisplayName: "closure-device", Role: "iot", IdentityConfidence: 0.55, FirstSeen: from.Add(-24 * time.Hour), LastSeen: middle}
	assetFirst, assetSecond := assetFixturePaths()
	flowFirst, _ := pagePath("/api/v1/flows", "")
	flowCursor := cursorFixture("flows-page-2")
	flowSecond, _ := pagePath("/api/v1/flows", flowCursor)
	investigationFirst, _ := pagePath("/api/v1/investigations", "")
	investigationCursor := cursorFixture("investigation-page-2")
	investigationSecond, _ := pagePath("/api/v1/investigations", investigationCursor)
	evidenceFirst, _ := pagePath("/api/v1/investigations/investigation-1/evidence", "")
	evidenceCursor := cursorFixture("evidence-page-2")
	evidenceSecond, _ := pagePath("/api/v1/investigations/investigation-1/evidence", evidenceCursor)
	alertsPath, _ := pagePath("/api/v1/alerts", "")
	scansPath, _ := pagePath("/api/v1/scans", "")
	flowOne := contracts.Flow{
		ID: "flow-1", SensorID: "sensor-1", Protocol: "tcp", SourceIP: "192.168.1.42", DestinationIP: "203.0.113.9", FirstSeen: middle, LastSeen: later,
		InitiatorIP: "192.168.1.42", InitiatorPort: 52345, ResponderIP: "203.0.113.9", ResponderPort: 443,
		InitiatorPackets: 10, ResponderPackets: 8, InitiatorBytes: 2200, ResponderBytes: 6400, Direction: "outbound",
		Initiator:   contracts.FlowEndpoint{IP: "192.168.1.42", Port: 52345, AssetID: "asset-1", Local: true},
		Responder:   contracts.FlowEndpoint{IP: "203.0.113.9", Port: 443, Local: false, Geo: contracts.GeoLocation{CountryCode: "US", Approximate: true}},
		CommunityID: "1:fixture-community-sensitive", Partial: false, CaptureComplete: true,
		AttributionStatus: "exact", AttributionCandidates: 1,
		Attributions: []contracts.DomainAttribution{{ID: "domain-evidence-1", Domain: "api.example-sensitive.test", NormalizedDomain: "api.example-sensitive.test", RegistrableDomain: "example-sensitive.test", FlowTime: later, ExpiresAt: &expires, Source: "tls-sni", Confidence: 0.99, Basis: "exact TLS", Selected: true}},
		Enrichment:   contracts.FlowEnrichment{ASN: 64500, CloudProvider: "example-cloud"},
		Intelligence: []contracts.TrafficClassification{{Category: "messaging", Service: "encrypted-channel", Provider: "api.example-sensitive.test", Domain: "api.example-sensitive.test", Confidence: 0.81}},
	}
	flowTwo := contracts.Flow{
		ID: "flow-2", SensorID: "sensor-2", Protocol: "udp", SourceIP: "192.168.1.99", DestinationIP: "198.51.100.10", FirstSeen: middle.Add(time.Hour), LastSeen: later,
		InitiatorIP: "192.168.1.99", InitiatorPort: 55000, ResponderIP: "198.51.100.10", ResponderPort: 443,
		InitiatorPackets: 5, ResponderPackets: 3, InitiatorBytes: 900, ResponderBytes: 1200, Direction: "outbound", InitiatorInferred: true,
		Initiator: contracts.FlowEndpoint{IP: "192.168.1.99", Port: 55000, AssetID: "asset-3", Local: true},
		Responder: contracts.FlowEndpoint{IP: "198.51.100.10", Port: 443, Local: false, Geo: contracts.GeoLocation{CountryCode: "CA", Approximate: true}},
		Partial:   true, CaptureComplete: false, FlushReason: "capacity", AttributionStatus: "ambiguous", AttributionCandidates: 2,
		Attributions: []contracts.DomainAttribution{
			{ID: "domain-evidence-2", Domain: "one.secret.test", NormalizedDomain: "one.secret.test", FlowTime: later, Source: "client-scoped-dns", Confidence: 0.65, Selected: true},
			{ID: "domain-evidence-3", Domain: "two.secret.test", NormalizedDomain: "two.secret.test", FlowTime: later, Source: "client-scoped-dns", Confidence: 0.64, Selected: true},
		},
	}
	source := &fixtureSource{
		responses: map[string]any{
			"/api/v1/version": version.Info{Product: "Overwatch", Version: "1.3.1", GoVersion: "go1.27", OS: "darwin", Arch: "arm64"},
			"/api/v1/sensors": map[string]any{"items": []contracts.Sensor{
				{ID: "sensor-1", Name: "living-room-appletv", Host: "operator@example.test", Version: "1.3.1", CaptureState: "running", LastHeartbeat: &heartbeat, PacketDrops: 2, SpoolBytes: 4096, CoverageMode: contracts.CoverageHostLocal, FlowTableCapacity: 2048, EventQueueCapacity: 2048, SpoolCapacityBytes: 64 << 20, LastSuccessfulDelivery: &delivered, HostMonitorState: "running"},
				{ID: "sensor-2", Name: "secret-session-token", Host: "/private/path/example", Version: "1.3.1", CaptureState: "degraded", LastHeartbeat: &heartbeat, PacketDrops: 4, SpoolBytes: 8192, CoverageMode: contracts.CoverageAdapterImport, FlowTableCapacity: 2048, EventQueueCapacity: 2048, SpoolCapacityBytes: 64 << 20},
			}},
			assetFirst:               contracts.Page[contracts.Asset]{Items: []contracts.Asset{assetOne}, NextCursor: cursorFixture("assets-page-2")},
			assetSecond:              contracts.Page[contracts.Asset]{Items: []contracts.Asset{assetTwo}},
			"/api/v1/assets/asset-3": assetThree,
			flowFirst:                contracts.Page[contracts.Flow]{Items: []contracts.Flow{flowOne}, NextCursor: flowCursor},
			flowSecond:               contracts.Page[contracts.Flow]{Items: []contracts.Flow{flowTwo}},
			alertsPath: contracts.Page[contracts.Alert]{Items: []contracts.Alert{{
				ID: "alert-1", RuleID: "network.watched_country", Title: "secret-session-token", Severity: "high", Confidence: 0.82, Status: "open", AssetID: "asset-2",
				Why: "192.168.1.42 contacted api.example-sensitive.test", Recommendation: "/private/path/example", Evidence: []contracts.Evidence{{ID: "raw", Summary: "operator@example.test"}},
				FirstOccurrence: middle, LastOccurrence: later, OccurrenceCount: 3, Metadata: map[string]any{"csrf": "secret-session-token", "flow_id": "flow-1"},
			}}},
			investigationFirst: contracts.Page[contracts.Investigation]{Items: []contracts.Investigation{{
				ID: "investigation-1", Title: "operator@example.test", Status: "open", RiskScore: 83, Confidence: 0.8, PrimaryAssetID: "asset-2", PrimaryDestination: "api.example-sensitive.test",
				FirstSeen: middle, LastSeen: later, OccurrenceCount: 4, CorrelationKey: "t13d1516h2_8daaf6152771_02713d6af862", Summary: "secret-session-token", Suppressed: true,
			}}, NextCursor: investigationCursor},
			investigationSecond: contracts.Page[contracts.Investigation]{Items: []contracts.Investigation{}},
			evidenceFirst:       contracts.Page[contracts.InvestigationEvidence]{Items: []contracts.InvestigationEvidence{{ID: "evidence-1", Type: "detection", ResourceID: "detection-sensitive-1", Summary: "192.168.1.42", Confidence: 0.8, Source: "overwatch-rule", Metadata: map[string]any{"token": "secret-session-token"}, ObservedAt: middle}}, NextCursor: evidenceCursor},
			evidenceSecond:      contracts.Page[contracts.InvestigationEvidence]{Items: []contracts.InvestigationEvidence{{ID: "evidence-2", Type: "detection", ResourceID: "detection-sensitive-2", Summary: "api.example-sensitive.test", Confidence: 0.7, Source: "pcap:/private/path/example", ObservedAt: later}}},
			scansPath: contracts.Page[contracts.ScanRun]{Items: []contracts.ScanRun{
				{ID: "scan-1", SensorID: "sensor-1", Profile: "routine", Status: "completed", StartedAt: middle, FinishedAt: &finished, TargetCount: 8, Discovered: 3, AuthorizedScope: "192.168.1.0/24", ActualTargets: []string{"192.168.1.42"}, EffectiveOptions: map[string]any{"argv": "secret-session-token"}},
				{ID: "scan-2", SensorID: "sensor-2", Profile: "thorough", Status: "cancelled", StartedAt: middle.Add(time.Hour), FinishedAt: &finished, TargetCount: 16, Discovered: 1, Errors: []string{"/private/path/example"}},
			}},
		},
		errors: map[string]error{},
		bytes:  map[string][]byte{"/api/v1/openapi.yaml": []byte("openapi: 3.1.0\ninfo:\n  version: 1.3.1\n")},
	}
	return source
}

func committedFixturePath(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate exporter test source")
	}
	return filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "experiments", "foundry", "fixtures", "synthetic-source-api.json")
}

func assetFixturePaths() (string, string) {
	first, _ := pagePath("/api/v1/assets", "")
	second, _ := pagePath("/api/v1/assets", cursorFixture("assets-page-2"))
	return first, second
}

func cursorFixture(value string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(value))
}

func fixtureKey() []byte {
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	return key
}

func fixtureOptions(output string, key []byte, now time.Time) Options {
	return Options{
		OutputDir:    output,
		From:         time.Date(2026, 8, 23, 0, 0, 0, 0, time.UTC),
		To:           time.Date(2026, 8, 30, 0, 0, 0, 0, time.UTC),
		PseudonymKey: append([]byte(nil), key...),
		MaxRecords:   10_000,
		MaxBytes:     64 << 20,
		Now:          func() time.Time { return now },
		ExportID:     "export:" + strings.Repeat("a", 64),
	}
}

func readBundleContents(t *testing.T, root string) string {
	t.Helper()
	var output strings.Builder
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		output.Write(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func assertPrivateModes(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		want := os.FileMode(0o600)
		if entry.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			return fmt.Errorf("%s mode=%#o want %#o", path, info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func assertManifestSemantics(t *testing.T, root string, totalBytes int64) {
	t.Helper()
	manifest := readManifest(t, root)
	if manifest.SourceKind != SourceKindAuthenticatedREST {
		t.Fatalf("live manifest source_kind=%q", manifest.SourceKind)
	}
	if manifest.ExportTimeBasis != ExportTimeBasisWallClock {
		t.Fatalf("live manifest export_time_basis=%q", manifest.ExportTimeBasis)
	}
	snapshots := readJSONLMaps(t, filepath.Join(root, "objects", "export_snapshots.jsonl"))
	if len(snapshots) != 1 || snapshots[0]["source_kind"] != SourceKindAuthenticatedREST || snapshots[0]["export_time_basis"] != ExportTimeBasisWallClock {
		t.Fatalf("live Export Snapshot provenance=%v", snapshots)
	}
	if manifest.TransactionallyConsistent || manifest.CutoffEnforced || !manifest.Complete {
		t.Fatalf("manifest overstates or understates semantics: %+v", manifest)
	}
	if manifest.TotalUncompressedBytes != totalBytes {
		t.Fatalf("manifest bytes=%d report=%d", manifest.TotalUncompressedBytes, totalBytes)
	}
	unsupported := map[string]bool{}
	for _, item := range manifest.UnsupportedDatasets {
		unsupported[item.Name] = true
	}
	for _, name := range []string{"detections", "services", "domain_attribution_history", "scan_findings", "flow_has_alert", "investigation_contains_alert", "scan_discovered_asset"} {
		if !unsupported[name] {
			t.Fatalf("manifest omits unsupported dataset %s", name)
		}
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(readme, []byte("produced through the\nauthenticated Overwatch REST API")) || bytes.Contains(readme, []byte("explicitly synthetic fixture")) {
		t.Fatalf("live README misstates provenance: %q", readme)
	}
}

func assertFlowSemantics(t *testing.T, root string) {
	t.Helper()
	flows := readJSONLMaps(t, filepath.Join(root, "objects", "flows.jsonl"))
	if len(flows) != 2 {
		t.Fatalf("flows=%d", len(flows))
	}
	var partial, exact map[string]any
	for _, flow := range flows {
		if flow["partial"] == true {
			partial = flow
		} else {
			exact = flow
		}
	}
	if partial["capture_complete"] != false || partial["flush_reason"] != "capacity" || partial["orientation_confidence"] != "inferred" || partial["domain_attribution_status"] != "ambiguous" {
		t.Fatalf("partial flow semantics changed: %+v", partial)
	}
	if _, exists := partial["domain_id"]; exists {
		t.Fatalf("ambiguous attribution became definitive: %+v", partial)
	}
	if exact["orientation_confidence"] != "observed" || exact["country_code"] != "US" {
		t.Fatalf("exact flow semantics changed: %+v", exact)
	}
	scans := readJSONLMaps(t, filepath.Join(root, "objects", "scans.jsonl"))
	for _, scan := range scans {
		if scan["cancelled"] == true && scan["negative_diff_permitted"] != false {
			t.Fatalf("cancelled scan permits negative inference: %+v", scan)
		}
	}
	investigations := readJSONLMaps(t, filepath.Join(root, "objects", "investigations.jsonl"))
	if investigations[0]["priority_semantics"] != "bounded heuristic operator priority; not a probability of compromise" || investigations[0]["suppression_adjusted"] != true {
		t.Fatalf("investigation score semantics changed: %+v", investigations[0])
	}
}

func readManifest(t *testing.T, root string) Manifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	return manifest
}

func readJSONLMaps(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	result := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		result = append(result, record)
	}
	return result
}

func compareBundleTrees(t *testing.T, left, right string) string {
	t.Helper()
	read := func(root string) map[string][]byte {
		result := map[string][]byte{}
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			result[filepath.ToSlash(relative)], err = os.ReadFile(path)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	leftFiles, rightFiles := read(left), read(right)
	if !reflect.DeepEqual(leftFiles, rightFiles) {
		leftNames := make([]string, 0, len(leftFiles))
		for name := range leftFiles {
			leftNames = append(leftNames, name)
		}
		sort.Strings(leftNames)
		return strings.Join(leftNames, ",")
	}
	return ""
}
