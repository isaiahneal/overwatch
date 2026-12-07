package foundrylab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	syntheticFixtureSchemaVersion = "1.0.0"
	maximumSyntheticFixtureBytes  = int64(8 << 20)
	maximumSyntheticResponses     = 10_000
	maximumSyntheticCanaryBytes   = 4 << 10
)

var syntheticForbiddenFieldLiterals = []string{
	`"macs"`,
	`"ips"`,
	`"hostnames"`,
	`"user_label"`,
	`"why"`,
	`"recommendation"`,
	`"metadata"`,
	`"authorized_scope"`,
	`"actual_targets"`,
	`"effective_options"`,
	`"summary"`,
	`"requested_at"`,
	`"finding_count"`,
}

// SyntheticOptions contains the deliberately small set of controls exposed by
// the offline fixture exporter. The fixture owns the time window and partial
// output is never permitted.
type SyntheticOptions struct {
	OutputDir    string
	PseudonymKey []byte
	Force        bool
	MaxRecords   int
	MaxBytes     int64
}

// SyntheticFixture is an in-memory, offline Source loaded from an explicitly
// synthetic fixture document. It never opens a socket or reads Overwatch
// configuration, credentials, databases, logs, or runtime state.
type SyntheticFixture struct {
	name          string
	schemaVersion string
	sourceDigest  string
	from          time.Time
	to            time.Time
	canaries      []string
	forbidden     []string
	jsonResponses map[string]json.RawMessage
	byteResponses map[string][]byte
	contentTypes  map[string]string
}

type syntheticFixtureDocument struct {
	FixtureSchemaVersion string          `json:"fixture_schema_version"`
	Name                 string          `json:"name"`
	Synthetic            bool            `json:"synthetic"`
	Notice               string          `json:"notice"`
	ExportWindow         syntheticWindow `json:"export_window"`
	Canaries             []string        `json:"canaries_that_must_not_appear_in_generated_bundle"`
	Forbidden            []string        `json:"additional_forbidden_output_literals"`
	ExpectedSemantics    json.RawMessage `json:"expected_semantics"`
	Responses            []struct {
		Method      string          `json:"method"`
		Path        string          `json:"path"`
		Status      int             `json:"status"`
		ContentType string          `json:"content_type"`
		Purpose     string          `json:"purpose"`
		Body        json.RawMessage `json:"body"`
		BodyText    string          `json:"body_text"`
	} `json:"responses"`
}

type syntheticWindow struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// LoadSyntheticFixture loads one bounded, regular local file and rejects any
// document that is not explicitly marked as an Overwatch Foundry Lab synthetic
// fixture. The returned source only replays the fixture's in-memory responses.
func LoadSyntheticFixture(path string) (*SyntheticFixture, error) {
	data, err := readSyntheticFixture(path)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document syntheticFixtureDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("decode synthetic Foundry Lab fixture: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, fmt.Errorf("decode synthetic Foundry Lab fixture trailer: %w", err)
	}
	if document.FixtureSchemaVersion != syntheticFixtureSchemaVersion || !document.Synthetic {
		return nil, errors.New("Foundry Lab fixture must use the supported schema and be explicitly synthetic")
	}
	if !strings.HasPrefix(document.Name, "overwatch-foundry-lab-synthetic-") || strings.TrimSpace(document.Notice) == "" {
		return nil, errors.New("Foundry Lab fixture is missing its synthetic identity or notice")
	}
	if len(document.ExpectedSemantics) == 0 || !json.Valid(document.ExpectedSemantics) {
		return nil, errors.New("Foundry Lab fixture is missing valid expected semantics")
	}
	from, err := time.Parse(time.RFC3339, document.ExportWindow.From)
	if err != nil {
		return nil, errors.New("Foundry Lab fixture has an invalid lower time bound")
	}
	to, err := time.Parse(time.RFC3339, document.ExportWindow.To)
	if err != nil {
		return nil, errors.New("Foundry Lab fixture has an invalid upper time bound")
	}
	from = from.UTC()
	to = to.UTC()
	if !from.Before(to) {
		return nil, errors.New("Foundry Lab fixture lower time bound must precede its upper time bound")
	}
	canaries, err := validateSyntheticCanaries(document.Canaries)
	if err != nil {
		return nil, err
	}
	forbidden, err := validateSyntheticLiterals(document.Forbidden, false)
	if err != nil {
		return nil, err
	}
	if len(document.Responses) == 0 || len(document.Responses) > maximumSyntheticResponses {
		return nil, errors.New("Foundry Lab fixture response count is outside the supported bound")
	}

	fixture := &SyntheticFixture{
		name:          document.Name,
		schemaVersion: document.FixtureSchemaVersion,
		sourceDigest:  syntheticFixtureDigest(data),
		from:          from,
		to:            to,
		canaries:      canaries,
		forbidden:     forbidden,
		jsonResponses: make(map[string]json.RawMessage, len(document.Responses)),
		byteResponses: make(map[string][]byte, len(document.Responses)),
		contentTypes:  make(map[string]string, len(document.Responses)),
	}
	for _, response := range document.Responses {
		if err := fixture.addResponse(response.Method, response.Path, response.Status, response.ContentType, response.Body, response.BodyText); err != nil {
			return nil, err
		}
	}
	return fixture, nil
}

// ExportSyntheticFixture builds a deterministic, complete bundle from one
// local synthetic fixture, then validates the installed artifact and checks
// that neither fixture canaries nor the pseudonym key leaked into it.
func ExportSyntheticFixture(ctx context.Context, fixturePath string, options SyntheticOptions) (Report, error) {
	fixture, err := LoadSyntheticFixture(fixturePath)
	if err != nil {
		return Report{}, err
	}
	fixtureContained, err := PathWithinDirectory(fixturePath, options.OutputDir)
	if err != nil {
		return Report{}, errors.New("inspect synthetic fixture/export containment")
	}
	if fixtureContained {
		return Report{}, errors.New("synthetic fixture must not be inside the export destination")
	}
	pseudonymizer, err := NewPseudonymizer(options.PseudonymKey)
	if err != nil {
		return Report{}, err
	}
	exportID, err := pseudonymizer.Token("export", fixture.identity())
	pseudonymizer.clear()
	if err != nil {
		return Report{}, errors.New("derive synthetic export identity")
	}
	fixedNow := fixture.to
	canaries := append([]string(nil), fixture.canaries...)
	canaries = append(canaries, fixture.forbidden...)
	canaries = append(canaries, syntheticForbiddenFieldLiterals...)
	canaries = append(canaries, keyOutputRepresentations(options.PseudonymKey)...)
	report, err := Export(ctx, fixture, Options{
		OutputDir:            options.OutputDir,
		From:                 fixture.from,
		To:                   fixture.to,
		PseudonymKey:         options.PseudonymKey,
		Force:                options.Force,
		MaxRecords:           options.MaxRecords,
		MaxBytes:             options.MaxBytes,
		Now:                  func() time.Time { return fixedNow },
		ExportID:             exportID,
		sourceKind:           SourceKindSyntheticFixture,
		exportTimeBasis:      ExportTimeBasisFixtureUpper,
		validateStagedBundle: func(root string) error { return scanSyntheticOutput(ctx, root, canaries) },
	})
	if err != nil {
		return Report{}, err
	}
	if !report.Complete {
		return Report{}, errors.New("synthetic Foundry Lab export unexpectedly produced a partial bundle")
	}
	if err := validateSyntheticOutput(ctx, report.Destination, canaries); err != nil {
		return Report{}, fmt.Errorf("validate installed synthetic Foundry Lab bundle: %w", err)
	}
	return report, nil
}

// Response returns a copy of one exact fixture response for a local-only test
// adapter. It performs no I/O and does not interpret the response body.
func (fixture *SyntheticFixture) Response(path string) (contentType string, body []byte, ok bool) {
	if fixture == nil {
		return "", nil, false
	}
	if encoded, exists := fixture.jsonResponses[path]; exists {
		return fixture.contentTypes[path], append([]byte(nil), encoded...), true
	}
	if encoded, exists := fixture.byteResponses[path]; exists {
		return fixture.contentTypes[path], append([]byte(nil), encoded...), true
	}
	return "", nil, false
}

// Window returns the fixed UTC interval declared by the synthetic fixture.
func (fixture *SyntheticFixture) Window() (time.Time, time.Time) {
	if fixture == nil {
		return time.Time{}, time.Time{}
	}
	return fixture.from, fixture.to
}

// Canaries returns a copy of source values that must not survive export.
func (fixture *SyntheticFixture) Canaries() []string {
	if fixture == nil {
		return nil
	}
	return append([]string(nil), fixture.canaries...)
}

func (fixture *SyntheticFixture) GetJSON(ctx context.Context, path string, output any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if fixture == nil {
		return errors.New("synthetic Foundry Lab fixture is nil")
	}
	encoded, exists := fixture.jsonResponses[path]
	if !exists {
		return fmt.Errorf("synthetic Foundry Lab fixture has no JSON response for %s", path)
	}
	return json.Unmarshal(encoded, output)
}

func (fixture *SyntheticFixture) GetBytes(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if fixture == nil {
		return nil, errors.New("synthetic Foundry Lab fixture is nil")
	}
	if maximum < 1 || maximum > HardMaxBytes {
		return nil, fmt.Errorf("synthetic fixture byte limit must be between 1 and %d", HardMaxBytes)
	}
	data, exists := fixture.byteResponses[path]
	if !exists {
		return nil, fmt.Errorf("synthetic Foundry Lab fixture has no byte response for %s", path)
	}
	if int64(len(data)) > maximum {
		return nil, fmt.Errorf("synthetic Foundry Lab fixture response exceeds bounded %d-byte limit", maximum)
	}
	return append([]byte(nil), data...), nil
}

func (fixture *SyntheticFixture) identity() string {
	return strings.Join([]string{BundleSchemaVersion, fixture.name, fixture.schemaVersion, fixture.sourceDigest, formatTime(fixture.from), formatTime(fixture.to)}, "|")
}

func syntheticFixtureDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func (fixture *SyntheticFixture) addResponse(method, path string, status int, contentType string, body json.RawMessage, bodyText string) error {
	if method != "GET" || status != 200 || !safeSyntheticAPIPath(path) {
		return errors.New("Foundry Lab fixture contains an unsupported response declaration")
	}
	if _, exists := fixture.jsonResponses[path]; exists {
		return errors.New("Foundry Lab fixture contains a duplicate response path")
	}
	if _, exists := fixture.byteResponses[path]; exists {
		return errors.New("Foundry Lab fixture contains a duplicate response path")
	}
	if bodyText != "" {
		if len(body) != 0 || path != "/api/v1/openapi.yaml" || contentType != "application/yaml" {
			return errors.New("Foundry Lab fixture contains an invalid byte response")
		}
		fixture.byteResponses[path] = []byte(bodyText)
		fixture.contentTypes[path] = contentType
		return nil
	}
	if len(body) == 0 || bytes.Equal(bytes.TrimSpace(body), []byte("null")) || !json.Valid(body) || contentType != "application/json" {
		return errors.New("Foundry Lab fixture contains an invalid JSON response")
	}
	fixture.jsonResponses[path] = append(json.RawMessage(nil), body...)
	fixture.contentTypes[path] = contentType
	return nil
}

func readSyntheticFixture(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" || strings.IndexByte(path, 0) >= 0 {
		return nil, errors.New("synthetic Foundry Lab fixture path is required")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > maximumSyntheticFixtureBytes {
		return nil, errors.New("synthetic Foundry Lab fixture must be a bounded regular file")
	}
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, errors.New("open synthetic Foundry Lab fixture")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("synthetic Foundry Lab fixture changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maximumSyntheticFixtureBytes+1))
	if err != nil || int64(len(data)) > maximumSyntheticFixtureBytes {
		return nil, errors.New("synthetic Foundry Lab fixture is unreadable or oversized")
	}
	return data, nil
}

func validateSyntheticCanaries(values []string) ([]string, error) {
	return validateSyntheticLiterals(values, true)
}

func validateSyntheticLiterals(values []string, required bool) ([]string, error) {
	if required && len(values) == 0 {
		return nil, errors.New("Foundry Lab fixture must declare privacy canaries")
	}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || value != strings.TrimSpace(value) || len(value) > maximumSyntheticCanaryBytes || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return nil, errors.New("Foundry Lab fixture contains an invalid privacy canary")
		}
		if seen[value] {
			return nil, errors.New("Foundry Lab fixture contains a duplicate privacy canary")
		}
		seen[value] = true
		result = append(result, value)
	}
	return result, nil
}

func keyOutputRepresentations(key []byte) []string {
	values := []string{
		string(key),
		hex.EncodeToString(key),
		base64.StdEncoding.EncodeToString(key),
		base64.RawStdEncoding.EncodeToString(key),
		base64.URLEncoding.EncodeToString(key),
		base64.RawURLEncoding.EncodeToString(key),
	}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func safeSyntheticAPIPath(raw string) bool {
	if raw == "" || len(raw) > 4096 {
		return false
	}
	reference, err := url.Parse(raw)
	if err != nil || reference.IsAbs() || reference.Host != "" || reference.User != nil || reference.Opaque != "" || reference.Fragment != "" {
		return false
	}
	if !strings.HasPrefix(reference.Path, "/api/v1/") || strings.Contains(reference.Path, "//") || strings.HasSuffix(reference.Path, "/") {
		return false
	}
	for _, segment := range strings.Split(reference.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return reference.RequestURI() == raw
}

func validateSyntheticOutput(ctx context.Context, root string, canaries []string) error {
	if err := validateBundle(ctx, root); err != nil {
		return err
	}
	return scanSyntheticOutput(ctx, root, canaries)
}

func scanSyntheticOutput(ctx context.Context, root string, canaries []string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		data, err := readBoundedFile(path, HardMaxBytes)
		if err != nil {
			return err
		}
		for index, canary := range canaries {
			if bytes.Contains(data, []byte(canary)) {
				return fmt.Errorf("generated bundle exposed synthetic privacy canary %d", index+1)
			}
		}
		return nil
	})
}
