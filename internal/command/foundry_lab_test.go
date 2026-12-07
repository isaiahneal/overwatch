package command

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/export/foundrylab"
)

func TestParseFoundryLabExportArgsFreezesDefaultUpperBound(t *testing.T) {
	frozen := time.Date(2026, 8, 30, 14, 15, 16, 123_000_000, time.FixedZone("fixture", -4*60*60))
	parsed, err := parseFoundryLabExportArgs([]string{
		"--output", "bundle",
		"--from", "2026-08-23T08:30:00-04:00",
		"--pseudonym-key-file", "fixture.key",
	}, frozen)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := parsed.From, time.Date(2026, 8, 23, 12, 30, 0, 0, time.UTC); !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("from=%v want UTC %v", got, want)
	}
	if got, want := parsed.To, frozen.UTC(); !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("to=%v want frozen UTC %v", got, want)
	}
	if parsed.MaxRecords != foundrylab.DefaultMaxRecords || parsed.MaxBytes != foundrylab.DefaultMaxBytes {
		t.Fatalf("default bounds=(%d,%d), want (%d,%d)", parsed.MaxRecords, parsed.MaxBytes, foundrylab.DefaultMaxRecords, foundrylab.DefaultMaxBytes)
	}
}

func TestParseFoundryLabExportArgsValidatesRequiredBoundsAndRange(t *testing.T) {
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	valid := []string{
		"--output", "bundle",
		"--from", "2026-08-29T00:00:00Z",
		"--to", "2026-08-30T00:00:00Z",
		"--pseudonym-key-file", "fixture.key",
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "output", args: []string{"--from", "2026-08-29T00:00:00Z", "--pseudonym-key-file", "fixture.key"}, want: "--output is required"},
		{name: "lower bound", args: []string{"--output", "bundle", "--pseudonym-key-file", "fixture.key"}, want: "--from is required"},
		{name: "key", args: []string{"--output", "bundle", "--from", "2026-08-29T00:00:00Z"}, want: "--pseudonym-key-file is required"},
		{name: "ordered range", args: append(append([]string{}, valid...), "--from", "2026-08-30T00:00:00Z"), want: "--from must be earlier"},
		{name: "positive records", args: append(append([]string{}, valid...), "--max-records", "0"), want: "--max-records must be between"},
		{name: "bounded records", args: append(append([]string{}, valid...), "--max-records", strconv.Itoa(foundrylab.HardMaxRecords+1)), want: "--max-records must be between"},
		{name: "positive bytes", args: append(append([]string{}, valid...), "--max-bytes", "-1"), want: "--max-bytes must be between"},
		{name: "bounded bytes", args: append(append([]string{}, valid...), "--max-bytes", strconv.FormatInt(foundrylab.HardMaxBytes+1, 10)), want: "--max-bytes must be between"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseFoundryLabExportArgs(test.args, now)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v want containing %q", err, test.want)
			}
		})
	}
}

func TestParseFoundryLabExportArgsAcceptsExplicitControls(t *testing.T) {
	parsed, err := parseFoundryLabExportArgs([]string{
		"--output", "bundle",
		"--from", "2026-08-29T00:00:00Z",
		"--to", "2026-08-30T00:00:00Z",
		"--pseudonym-key-file", "fixture.key",
		"--allow-partial",
		"--force",
		"--max-records", "42",
		"--max-bytes", "4096",
	}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.AllowPartial || !parsed.Force || parsed.MaxRecords != 42 || parsed.MaxBytes != 4096 {
		t.Fatalf("unexpected controls: %+v", parsed)
	}
}

func TestParseFoundryLabFixtureArgsRequiresExplicitOfflineInputs(t *testing.T) {
	parsed, err := parseFoundryLabFixtureArgs([]string{
		"--fixture", "synthetic.json",
		"--output", "fixture-bundle",
		"--pseudonym-key-file", "fixture.key",
		"--force",
		"--max-records", "42",
		"--max-bytes", "4096",
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Fixture != "synthetic.json" || parsed.OutputDir != "fixture-bundle" || parsed.PseudonymKeyFile != "fixture.key" || !parsed.Force || parsed.MaxRecords != 42 || parsed.MaxBytes != 4096 {
		t.Fatalf("unexpected fixture controls: %+v", parsed)
	}
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "fixture", args: []string{"--output", "bundle", "--pseudonym-key-file", "key"}, want: "--fixture is required"},
		{name: "output", args: []string{"--fixture", "fixture", "--pseudonym-key-file", "key"}, want: "--output is required"},
		{name: "key", args: []string{"--fixture", "fixture", "--output", "bundle"}, want: "--pseudonym-key-file is required"},
		{name: "no time override", args: []string{"--fixture", "fixture", "--output", "bundle", "--pseudonym-key-file", "key", "--from", "2026-08-23T00:00:00Z"}, want: "flag provided but not defined"},
		{name: "no partial", args: []string{"--fixture", "fixture", "--output", "bundle", "--pseudonym-key-file", "key", "--allow-partial"}, want: "flag provided but not defined"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseFoundryLabFixtureArgs(test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v want containing %q", err, test.want)
			}
		})
	}
	inside, err := foundrylab.PathWithinDirectory("bundle/private.key", "bundle")
	if err != nil || !inside {
		t.Fatalf("key/output containment check failed: inside=%t error=%v", inside, err)
	}
	inside, err = foundrylab.PathWithinDirectory("private.key", "bundle")
	if err != nil || inside {
		t.Fatal("key/output containment check is incorrect")
	}
}

func TestFoundryLabFixtureExportRejectsCaseAliasedKeyInsideForcedOutput(t *testing.T) {
	root := t.TempDir()
	actualOutput := filepath.Join(root, "CaseBundle")
	if err := os.Mkdir(actualOutput, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasedOutput := filepath.Join(root, "casebundle")
	actualInfo, err := os.Stat(actualOutput)
	if err != nil {
		t.Fatal(err)
	}
	aliasInfo, err := os.Stat(aliasedOutput)
	if err != nil || !os.SameFile(actualInfo, aliasInfo) {
		t.Skip("filesystem does not expose case-insensitive aliases")
	}
	keyPath := filepath.Join(actualOutput, "foundry-lab.key")
	if err := foundrylab.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	status := Execute([]string{
		"experimental", "foundry", "export-fixture",
		"--fixture", committedFoundryFixturePath(t),
		"--output", aliasedOutput,
		"--pseudonym-key-file", keyPath,
		"--force",
	}, Environment{Stdout: &stdout, Stderr: &stderr})
	if status == ExitOK || !strings.Contains(stderr.String(), "must not be inside --output") {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout.String(), stderr.String())
	}
	after, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("case-aliased forced output changed key: error=%v", err)
	}
}

func TestFoundryLabKeygenIsLocalOwnerOnlyAndRefusesOverwrite(t *testing.T) {
	// A deliberately incomplete session override proves key generation never
	// enters the authenticated control-plane path.
	t.Setenv("OVERWATCH_SESSION_TOKEN", "not-used-by-keygen")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "")
	root := t.TempDir()
	keyPath := filepath.Join(root, "private", "foundry-lab.key")
	missingConfig := filepath.Join(root, "does-not-exist.yaml")
	var stdout, stderr bytes.Buffer
	environment := Environment{Stdout: &stdout, Stderr: &stderr}
	status := Execute([]string{
		"--config", missingConfig,
		"experimental", "foundry", "keygen", "--output", keyPath,
	}, environment)
	if status != ExitOK {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout.String(), stderr.String())
	}
	encoded, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != 65 || encoded[64] != '\n' {
		t.Fatalf("key file has non-canonical length or terminator: %d bytes", len(encoded))
	}
	if _, err := hex.DecodeString(string(encoded[:64])); err != nil || string(encoded[:64]) != strings.ToLower(string(encoded[:64])) {
		t.Fatalf("key file is not lowercase hexadecimal: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("key mode=%#o want 0600", got)
	}
	if bytes.Contains(stdout.Bytes(), bytes.TrimSpace(encoded)) || bytes.Contains(stderr.Bytes(), bytes.TrimSpace(encoded)) {
		t.Fatal("key material appeared in command output")
	}

	before := append([]byte(nil), encoded...)
	stdout.Reset()
	stderr.Reset()
	if status := Execute([]string{"experimental", "foundry", "keygen", "--output", keyPath}, environment); status != ExitUnavailable {
		t.Fatalf("overwrite status=%d want=%d", status, ExitUnavailable)
	}
	after, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("existing key changed after refused overwrite")
	}
}

func TestFoundryLabKeygenJSONDoesNotExposeKey(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "foundry-lab.key")
	var stdout, stderr bytes.Buffer
	status := Execute([]string{"--json", "experimental", "foundry", "keygen", "--output", keyPath}, Environment{Stdout: &stdout, Stderr: &stderr})
	if status != ExitOK || stderr.Len() != 0 {
		t.Fatalf("status=%d stderr=%q", status, stderr.String())
	}
	var report foundryLabKeygenReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Created || report.Output != keyPath {
		t.Fatalf("unexpected report: %+v", report)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stdout.Bytes(), bytes.TrimSpace(key)) {
		t.Fatal("JSON report exposed key material")
	}
}

func TestFoundryLabFixtureExportIsOfflineCompleteAndValidated(t *testing.T) {
	// Incomplete session overrides and a missing config prove this verb does not
	// enter configuration, authentication, TLS, or HTTP code paths.
	t.Setenv("OVERWATCH_SESSION_TOKEN", "must-not-be-used")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "")
	root := t.TempDir()
	keyPath := filepath.Join(root, "keys", "foundry-lab.key")
	if err := foundrylab.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "foundry-fixture-bundle")
	missingConfig := filepath.Join(root, "missing-overwatch.yaml")
	var stdout, stderr bytes.Buffer
	status := Execute([]string{
		"--config", missingConfig,
		"experimental", "foundry", "export-fixture",
		"--fixture", committedFoundryFixturePath(t),
		"--output", output,
		"--pseudonym-key-file", keyPath,
	}, Environment{Stdout: &stdout, Stderr: &stderr})
	if status != ExitOK || stderr.Len() != 0 {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "complete") || !strings.Contains(stdout.String(), "explicit local synthetic fixture") || !strings.Contains(stdout.String(), "synthetic_fixture (export time basis: fixture_window_upper_bound)") {
		t.Fatalf("fixture export output does not state completion and offline source: %q", stdout.String())
	}
	if err := foundrylab.ValidateBundle(output); err != nil {
		t.Fatalf("validate CLI fixture bundle: %v", err)
	}

	stdout.Reset()
	secondOutput := filepath.Join(root, "foundry-fixture-bundle-json")
	status = Execute([]string{
		"--json", "--config", missingConfig,
		"experimental", "foundry", "export-fixture",
		"--fixture", committedFoundryFixturePath(t),
		"--output", secondOutput,
		"--pseudonym-key-file", keyPath,
	}, Environment{Stdout: &stdout, Stderr: &stderr})
	if status != ExitOK || stderr.Len() != 0 {
		t.Fatalf("JSON status=%d stderr=%q", status, stderr.String())
	}
	var report foundrylab.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Complete || report.Destination != secondOutput || report.ExportID == "" || report.SourceKind != foundrylab.SourceKindSyntheticFixture || report.ExportTimeBasis != foundrylab.ExportTimeBasisFixtureUpper {
		t.Fatalf("unexpected JSON fixture report: %+v", report)
	}
}

func TestFoundryLabAPISourceRejectsURLsAndBoundsByteResponses(t *testing.T) {
	t.Setenv("OVERWATCH_SESSION_TOKEN", "fixture-session")
	t.Setenv("OVERWATCH_SESSION_USER_AGENT", "fixture-agent")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1/openapi.yaml" {
			http.NotFound(writer, request)
			return
		}
		cookie, err := request.Cookie("overwatch_session")
		if err != nil || cookie.Value != "fixture-session" || request.UserAgent() != "fixture-agent" {
			http.Error(writer, "missing session", http.StatusUnauthorized)
			return
		}
		_, _ = writer.Write([]byte("openapi: 3.1.0\n"))
	}))
	defer server.Close()

	source := foundryLabAPISource{baseURL: server.URL}
	ctx := context.WithValue(t.Context(), controlPlaneHTTPClientKey{}, server.Client())
	data, err := source.GetBytes(ctx, "/api/v1/openapi.yaml", 64)
	if err != nil || string(data) != "openapi: 3.1.0\n" {
		t.Fatalf("data=%q error=%v", data, err)
	}
	if _, err := source.GetBytes(ctx, "/api/v1/openapi.yaml", 4); err == nil || !strings.Contains(err.Error(), "bounded 4-byte limit") {
		t.Fatalf("expected bounded response error, got %v", err)
	}
	for _, invalid := range []string{
		server.URL + "/api/v1/openapi.yaml",
		"//outside.example/api/v1/openapi.yaml",
		"/api/v1/../secrets",
		"/api/v1//assets",
		"/api/v1/assets/",
		"/not-api/v1/openapi.yaml",
	} {
		t.Run(invalid, func(t *testing.T) {
			_, err := source.endpoint(invalid)
			if err == nil {
				t.Fatalf("accepted unsafe source path %q", invalid)
			}
		})
	}
}

func TestFoundryLabAPISourceReturnsStructuredHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		http.Error(writer, "not available", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	ctx := context.WithValue(t.Context(), controlPlaneHTTPClientKey{}, server.Client())
	_, err := (foundryLabAPISource{baseURL: server.URL}).GetBytes(ctx, "/api/v1/openapi.yaml", 64)
	var responseErr apiError
	if !errors.As(err, &responseErr) || responseErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("error=%v want structured 503", err)
	}
}

func TestFoundryLabHelpAndCompletionsExposeExperimentalSurface(t *testing.T) {
	var stdout, stderr bytes.Buffer
	environment := Environment{Stdout: &stdout, Stderr: &stderr}
	if status := Execute([]string{"help"}, environment); status != ExitOK {
		t.Fatalf("help status=%d", status)
	}
	for _, required := range []string{"experimental foundry keygen", "experimental foundry export", "experimental foundry export-fixture", "--fixture", "--pseudonym-key-file", "--allow-partial", "--max-bytes"} {
		if !strings.Contains(stdout.String(), required) {
			t.Fatalf("help omits %q", required)
		}
	}
	for _, shell := range []string{"bash", "zsh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			stdout.Reset()
			stderr.Reset()
			if status := runCompletion(environment, []string{shell}); status != ExitOK {
				t.Fatalf("completion status=%d", status)
			}
			for _, required := range []string{"experimental", "foundry", "keygen", "export-fixture", "fixture", "output", "pseudonym-key-file", "max-bytes"} {
				if !strings.Contains(stdout.String(), required) {
					t.Fatalf("completion omits %q", required)
				}
			}
		})
	}
}

func committedFoundryFixturePath(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate command test source")
	}
	return filepath.Join(filepath.Dir(currentFile), "..", "..", "experiments", "foundry", "fixtures", "synthetic-source-api.json")
}
