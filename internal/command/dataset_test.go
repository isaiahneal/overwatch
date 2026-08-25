package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/enrichment"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const validOUIFixture = "Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,Fixture Networks,Example\n"

func TestDatasetAtomicReplacementCommitsValidatedFile(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	if err := os.WriteFile(destination, []byte("previous-valid-copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := datasetSpec{
		Name:         datasetOUI,
		Type:         "vendor-prefix",
		Path:         destination,
		Format:       "ieee-registry-csv",
		MaximumBytes: 4096,
	}

	validation, err := replaceDatasetAtomically(context.Background(), spec, strings.NewReader(validOUIFixture))
	if err != nil {
		t.Fatalf("replace dataset: %v", err)
	}
	wantDigest := sha256.Sum256([]byte(validOUIFixture))
	if want := "sha256:" + hex.EncodeToString(wantDigest[:]); validation.Checksum != want {
		t.Fatalf("checksum=%q want=%q", validation.Checksum, want)
	}
	if validation.RecordCount != 1 || validation.Version != "ieee-registry-csv-v1" {
		t.Fatalf("unexpected validation result: %+v", validation)
	}
	contents, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(contents, []byte(validOUIFixture)) {
		t.Fatalf("destination contents=%q", contents)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Fatalf("destination permissions=%#o want=%#o", got, os.FileMode(0o640))
	}
	assertNoDatasetStageFiles(t, directory, destination)
}

func TestDatasetFailedValidationRetainsLastKnownGood(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	lastKnownGood := []byte(validOUIFixture)
	if err := os.WriteFile(destination, lastKnownGood, 0o640); err != nil {
		t.Fatal(err)
	}
	spec := datasetSpec{
		Name:         datasetOUI,
		Type:         "vendor-prefix",
		Path:         destination,
		Format:       "ieee-registry-csv",
		MaximumBytes: 4096,
	}

	if _, err := replaceDatasetAtomically(context.Background(), spec, strings.NewReader("bad,header\n")); err == nil {
		t.Fatal("invalid replacement was accepted")
	}
	contents, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(contents, lastKnownGood) {
		t.Fatalf("failed validation changed last-known-good file: %q", contents)
	}
	assertNoDatasetStageFiles(t, directory, destination)
}

func TestDatasetOversizeFailureRetainsLastKnownGood(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	lastKnownGood := []byte(validOUIFixture)
	if err := os.WriteFile(destination, lastKnownGood, 0o640); err != nil {
		t.Fatal(err)
	}
	spec := datasetSpec{Name: datasetOUI, Path: destination, MaximumBytes: 8}
	if _, err := replaceDatasetAtomically(context.Background(), spec, strings.NewReader(validOUIFixture)); err == nil {
		t.Fatal("oversized replacement was accepted")
	}
	contents, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(contents, lastKnownGood) {
		t.Fatal("oversized replacement changed last-known-good file")
	}
	assertNoDatasetStageFiles(t, directory, destination)
}

func TestDatasetFailedImportPersistsAttemptWithoutInvalidatingLastKnownGood(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	if err := os.WriteFile(destination, []byte(validOUIFixture), 0o640); err != nil {
		t.Fatal(err)
	}
	invalidSource := filepath.Join(directory, "invalid.csv")
	if err := os.WriteFile(invalidSource, []byte("bad,header\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	validatedAt := time.Date(2026, time.August, 24, 12, 0, 0, 0, time.UTC)
	attemptedAt := validatedAt.Add(24 * time.Hour)
	expiresAt := validatedAt.Add(30 * 24 * time.Hour)
	previous := contracts.DatasetState{
		Name:            datasetOUI,
		Type:            "vendor-prefix",
		Source:          "IEEE fixture",
		LocalPath:       destination,
		Format:          "ieee-registry-csv",
		Version:         "fixture-v1",
		Checksum:        "sha256:last-known-good",
		LastValidatedAt: &validatedAt,
		ExpiresAt:       &expiresAt,
		RecordCount:     int64Pointer(1),
		Valid:           true,
	}
	registry := &recordingDatasetRegistry{}
	spec := datasetSpec{Name: datasetOUI, Type: "vendor-prefix", Source: "IEEE fixture", Path: destination, Format: "ieee-registry-csv", MaximumBytes: 4096}

	state, err := importDataset(context.Background(), registry, spec, previous, invalidSource, attemptedAt)
	if err == nil {
		t.Fatal("invalid import succeeded")
	}
	if !state.Valid || state.Checksum != previous.Checksum || state.LastValidatedAt == nil || !state.LastValidatedAt.Equal(validatedAt) {
		t.Fatalf("last-known-good state was not retained: %+v", state)
	}
	if state.ExpiresAt == nil || !state.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("failed attempt changed the freshness deadline: %+v", state)
	}
	if state.LastUpdateAttempt == nil || !state.LastUpdateAttempt.Equal(attemptedAt) || state.LastError == "" {
		t.Fatalf("failed-attempt diagnostics were not recorded: %+v", state)
	}
	if registry.upserts != 1 || registry.state.LastError == "" || !registry.state.Valid {
		t.Fatalf("registry state=%+v upserts=%d", registry.state, registry.upserts)
	}
}

func TestDatasetRegistryFailureRollsBackValidatedReplacement(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	lastKnownGood := []byte(validOUIFixture)
	if err := os.WriteFile(destination, lastKnownGood, 0o640); err != nil {
		t.Fatal(err)
	}
	candidatePath := filepath.Join(directory, "candidate.csv")
	candidate := strings.Replace(validOUIFixture, "Fixture Networks", "Candidate Networks", 1)
	if err := os.WriteFile(candidatePath, []byte(candidate), 0o600); err != nil {
		t.Fatal(err)
	}
	validatedAt := time.Date(2026, time.August, 24, 12, 0, 0, 0, time.UTC)
	previous := contracts.DatasetState{
		Name:            datasetOUI,
		Type:            "vendor-prefix",
		Source:          "IEEE fixture",
		LocalPath:       destination,
		Format:          "ieee-registry-csv",
		Version:         "fixture-v1",
		Checksum:        "sha256:last-known-good",
		LastValidatedAt: &validatedAt,
		Valid:           true,
	}
	registry := &recordingDatasetRegistry{upsertErr: errors.New("fixture registry unavailable")}
	spec := datasetSpec{Name: datasetOUI, Type: "vendor-prefix", Source: "IEEE fixture", Path: destination, Format: "ieee-registry-csv", MaximumBytes: 4096, MaxAge: 30 * 24 * time.Hour}

	state, err := importDataset(context.Background(), registry, spec, previous, candidatePath, validatedAt.Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("registry failure did not report rollback: %v", err)
	}
	contents, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(contents, lastKnownGood) {
		t.Fatalf("registry failure left candidate bytes live: %q", contents)
	}
	if !state.Valid || state.Checksum != previous.Checksum || state.Version != previous.Version {
		t.Fatalf("returned state does not describe the restored dataset: %+v", state)
	}
	if registry.upserts != 1 {
		t.Fatalf("registry writes=%d want=1", registry.upserts)
	}
	assertNoDatasetStageFiles(t, directory, destination)
}

func TestDatasetDirectorySyncPrecedesRegistryCommit(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	if err := os.WriteFile(destination, []byte(validOUIFixture), 0o640); err != nil {
		t.Fatal(err)
	}
	candidatePath := filepath.Join(directory, "candidate.csv")
	candidate := strings.Replace(validOUIFixture, "Fixture Networks", "Durable Networks", 1)
	if err := os.WriteFile(candidatePath, []byte(candidate), 0o600); err != nil {
		t.Fatal(err)
	}

	events := []string{}
	originalSync := datasetSyncDirectory
	datasetSyncDirectory = func(path string) error {
		events = append(events, "directory-sync")
		return originalSync(path)
	}
	t.Cleanup(func() { datasetSyncDirectory = originalSync })
	registry := &recordingDatasetRegistry{onUpsert: func() { events = append(events, "registry-upsert") }}
	spec := datasetSpec{Name: datasetOUI, Type: "vendor-prefix", Path: destination, Format: "ieee-registry-csv", MaximumBytes: 4096}

	if _, err := importDataset(context.Background(), registry, spec, contracts.DatasetState{}, candidatePath, time.Now()); err != nil {
		t.Fatal(err)
	}
	want := []string{"directory-sync", "registry-upsert", "directory-sync"}
	if strings.Join(events, ",") != strings.Join(want, ",") {
		t.Fatalf("durability events = %v, want %v", events, want)
	}
}

func TestDatasetDirectorySyncFailureRestoresPreviousBytesBeforeFailureState(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	previousBytes := []byte(validOUIFixture)
	if err := os.WriteFile(destination, previousBytes, 0o640); err != nil {
		t.Fatal(err)
	}
	candidatePath := filepath.Join(directory, "candidate.csv")
	candidate := strings.Replace(validOUIFixture, "Fixture Networks", "Unsynced Networks", 1)
	if err := os.WriteFile(candidatePath, []byte(candidate), 0o600); err != nil {
		t.Fatal(err)
	}

	events := []string{}
	originalSync := datasetSyncDirectory
	syncCalls := 0
	datasetSyncDirectory = func(path string) error {
		syncCalls++
		events = append(events, "directory-sync")
		if syncCalls == 1 {
			return errors.New("fixture directory sync failure")
		}
		return originalSync(path)
	}
	t.Cleanup(func() { datasetSyncDirectory = originalSync })
	registry := &recordingDatasetRegistry{onUpsert: func() { events = append(events, "registry-upsert") }}
	spec := datasetSpec{Name: datasetOUI, Type: "vendor-prefix", Path: destination, Format: "ieee-registry-csv", MaximumBytes: 4096}

	previous := contracts.DatasetState{
		Name:      datasetOUI,
		Type:      "vendor-prefix",
		LocalPath: destination,
		Format:    "ieee-registry-csv",
		Valid:     true,
		Checksum:  "sha256:previous",
	}
	state, err := importDataset(context.Background(), registry, spec, previous, candidatePath, time.Now())
	if err == nil || !strings.Contains(err.Error(), "fsync dataset directory after replacement") {
		t.Fatalf("directory sync failure = %v", err)
	}
	contents, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(contents, previousBytes) {
		t.Fatalf("directory sync failure left replacement live: %q", contents)
	}
	if !state.Valid || state.Checksum != "sha256:previous" || state.LastError == "" {
		t.Fatalf("failure state does not retain previous registry facts: %+v", state)
	}
	want := []string{"directory-sync", "directory-sync", "registry-upsert"}
	if strings.Join(events, ",") != strings.Join(want, ",") {
		t.Fatalf("rollback events = %v, want %v", events, want)
	}
	assertNoDatasetStageFiles(t, directory, destination)
}

func TestDatasetSuccessfulStateExpiresAndBecomesStale(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "oui.csv")
	if err := os.WriteFile(destination, []byte(validOUIFixture), 0o640); err != nil {
		t.Fatal(err)
	}
	validatedAt := time.Date(2026, time.August, 25, 12, 0, 0, 0, time.UTC)
	maxAge := 45 * 24 * time.Hour
	spec := datasetSpec{Name: datasetOUI, Type: "vendor-prefix", Source: "IEEE fixture", Path: destination, Format: "ieee-registry-csv", MaximumBytes: 4096, MaxAge: maxAge}
	state := successfulDatasetState(initialDatasetState(spec, contracts.DatasetState{}), datasetValidation{Version: "fixture-v2", Checksum: "sha256:fixture", RecordCount: 1}, validatedAt, maxAge)
	if state.ExpiresAt == nil || !state.ExpiresAt.Equal(validatedAt.Add(maxAge)) || state.Stale || !state.Valid {
		t.Fatalf("successful dataset freshness state=%+v", state)
	}
	stored := map[string]contracts.DatasetState{datasetOUI: state}
	if got := configuredDatasetStatesAt([]datasetSpec{spec}, stored, state.ExpiresAt.Add(-time.Nanosecond))[0]; got.Stale {
		t.Fatalf("dataset became stale before its deadline: %+v", got)
	}
	if got := configuredDatasetStatesAt([]datasetSpec{spec}, stored, *state.ExpiresAt)[0]; !got.Stale || !got.Valid {
		t.Fatalf("dataset did not become stale-but-usable at its deadline: %+v", got)
	}
}

func TestDatasetPublicSuffixValidationIsStrictAndBounded(t *testing.T) {
	directory := t.TempDir()
	validPath := filepath.Join(directory, "valid.dat")
	if err := os.WriteFile(validPath, []byte("// fixture\ncom\nco.uk\n*.ck\n!www.ck\n公司.cn\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	validation, err := validatePublicSuffixDataset(validPath)
	if err != nil {
		t.Fatalf("validate public suffix fixture: %v", err)
	}
	if validation.RecordCount != 5 {
		t.Fatalf("record count=%d want=5", validation.RecordCount)
	}

	invalidPath := filepath.Join(directory, "invalid.dat")
	if err := os.WriteFile(invalidPath, []byte("com\ncom\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := validatePublicSuffixDataset(invalidPath); err == nil {
		t.Fatal("duplicate public suffix rule was accepted")
	}
}

func TestDatasetCloudFormatRequiresEverySupportedProvider(t *testing.T) {
	directory := t.TempDir()
	validPath := filepath.Join(directory, "cloud.json")
	valid := `{"format":"overwatch-cloud-ranges-v1","version":"fixture-v1","prefixes":[` +
		`{"prefix":"203.0.113.0/24","provider":"aws","service":"EC2","region":"us-east-1"},` +
		`{"prefix":"198.51.100.0/24","provider":"azure","service":"AzureCloud","region":"eastus"},` +
		`{"prefix":"192.0.2.0/24","provider":"gcp","service":"Google Cloud","region":"us-east1"},` +
		`{"prefix":"2001:db8::/32","provider":"cloudflare","service":"edge","region":"global"}]}`
	if err := os.WriteFile(validPath, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	validation, err := validateCloudRangesDataset(validPath)
	if err != nil {
		t.Fatalf("validate cloud fixture: %v", err)
	}
	if validation.RecordCount != 4 || validation.Version != "fixture-v1" {
		t.Fatalf("unexpected cloud validation: %+v", validation)
	}

	incompletePath := filepath.Join(directory, "incomplete.json")
	incomplete := `{"format":"overwatch-cloud-ranges-v1","version":"fixture-v1","prefixes":[{"prefix":"203.0.113.0/24","provider":"aws"}]}`
	if err := os.WriteFile(incompletePath, []byte(incomplete), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := validateCloudRangesDataset(incompletePath); err == nil {
		t.Fatal("partial provider dataset was accepted")
	}
}

func TestDatasetUpdateURLRejectsCredentialBearingAndNonHTTPSSources(t *testing.T) {
	for _, source := range []string{
		"http://example.test/dataset",
		"https://operator:secret@example.test/dataset",
		"https://example.test/dataset?token=secret",
		"official provider ranges",
	} {
		if parsed, err := parseDatasetUpdateURL(source); err == nil {
			t.Fatalf("source %q parsed unexpectedly as %s", source, parsed)
		}
	}
	if _, err := parseDatasetUpdateURL("https://example.test/dataset.json"); err != nil {
		t.Fatalf("credential-free HTTPS source rejected: %v", err)
	}
}

func FuzzDatasetControlValidators(f *testing.F) {
	f.Add("com", "https://example.test/dataset.json")
	f.Add("*.ck", "https://operator:secret@example.test/dataset")
	f.Add("bad..rule", "not-a-url")
	f.Fuzz(func(t *testing.T, publicSuffixRule, updateURL string) {
		if len(publicSuffixRule) > 4096 || len(updateURL) > 4096 {
			return
		}
		_, _ = enrichment.ParsePublicSuffixList(strings.NewReader(publicSuffixRule), 1)
		_, _ = parseDatasetUpdateURL(updateURL)
	})
}

func assertNoDatasetStageFiles(t *testing.T, directory, destination string) {
	t.Helper()
	for _, pattern := range []string{"." + filepath.Base(destination) + ".tmp-*", "." + filepath.Base(destination) + ".rollback-*"} {
		matches, err := filepath.Glob(filepath.Join(directory, pattern))
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) != 0 {
			t.Fatalf("dataset recovery files were not cleaned up: %v", matches)
		}
	}
}

type recordingDatasetRegistry struct {
	state     contracts.DatasetState
	upserts   int
	upsertErr error
	onUpsert  func()
}

func (registry *recordingDatasetRegistry) ListDatasets(context.Context) ([]contracts.DatasetState, error) {
	return nil, nil
}

func (registry *recordingDatasetRegistry) UpsertDataset(_ context.Context, state contracts.DatasetState) error {
	registry.upserts++
	if registry.onUpsert != nil {
		registry.onUpsert()
	}
	if registry.upsertErr != nil {
		return registry.upsertErr
	}
	registry.state = state
	return nil
}
