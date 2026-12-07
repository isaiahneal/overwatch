package foundrylab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maximumJSONLRecordBytes = 8 << 20

var strictPseudonymPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*:[0-9a-f]{64}$`)

func validateBuiltRecords(exportID string, built builtBundle) error {
	return validateBuiltRecordsContext(context.Background(), exportID, built)
}

func validateBuiltRecordsContext(ctx context.Context, exportID string, built builtBundle) error {
	objectIDs := map[string]map[string]bool{}
	linkRows := map[string][]map[string]any{}
	seenOutputs := map[string]bool{}
	for _, file := range built.Files {
		if err := ctx.Err(); err != nil {
			return err
		}
		definition, exists := schemaDefinition(file.Name)
		if !exists || definition.Path != file.Path || definition.SchemaPath != file.SchemaPath || definition.Link != file.Link {
			return fmt.Errorf("%s is not a supported Foundry Lab output definition", file.Name)
		}
		if seenOutputs[file.Name] {
			return fmt.Errorf("bundle repeats output %s", file.Name)
		}
		seenOutputs[file.Name] = true
		schemaBytes, err := marshalSchema(file.Name, file.SchemaRecord)
		if err != nil {
			return err
		}
		var schema jsonSchema
		if err := json.Unmarshal(schemaBytes, &schema); err != nil {
			return fmt.Errorf("decode generated schema %s: %w", file.Name, err)
		}
		ids := map[string]bool{}
		for _, rawRecord := range file.Records {
			if err := ctx.Err(); err != nil {
				return err
			}
			encoded, err := json.Marshal(rawRecord)
			if err != nil {
				return fmt.Errorf("encode %s record for validation: %w", file.Name, err)
			}
			record, err := decodeRecordObject(encoded)
			if err != nil {
				return fmt.Errorf("decode %s record for validation: %w", file.Name, err)
			}
			identifier, err := validateRecordMap(file.Name, exportID, schema, record)
			if err != nil {
				return err
			}
			if ids[identifier] {
				return fmt.Errorf("%s contains duplicate primary key %s", file.Name, identifier)
			}
			ids[identifier] = true
			if file.Link {
				linkRows[file.Name] = append(linkRows[file.Name], record)
			}
		}
		if !file.Link {
			objectIDs[file.Name] = ids
		}
	}
	return validateLinkEndpointsContext(ctx, objectIDs, linkRows)
}

// ValidateBundle verifies file permissions, checksums, schemas, JSONL row
// counts, primary keys, flat allowlisted fields, and relationship closure.
func ValidateBundle(root string) error {
	return validateBundle(context.Background(), root)
}

func validateBundle(ctx context.Context, root string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root = filepath.Clean(root)
	rootInfo, err := os.Lstat(root)
	if err != nil || !isRealDirectory(rootInfo) || rootInfo.Mode().Perm()&0o077 != 0 {
		return errors.New("bundle root must be an owner-only real directory")
	}
	manifestBytes, err := readBoundedFile(filepath.Join(root, "manifest.json"), 8<<20)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(manifestBytes))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return fmt.Errorf("decode manifest: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return fmt.Errorf("decode manifest trailer: %w", err)
	}
	if manifest.BundleSchemaVersion != BundleSchemaVersion {
		return fmt.Errorf("unsupported bundle schema version %q; regenerate with the current exporter (expected %s)", manifest.BundleSchemaVersion, BundleSchemaVersion)
	}
	if manifest.PrivacyMode != PrivacyMode || manifest.ExportID == "" {
		return errors.New("manifest identity or privacy mode is invalid")
	}
	if manifest.PseudonymAlgorithm != PseudonymAlgorithm {
		return errors.New("manifest pseudonym algorithm is invalid")
	}
	if manifest.SourceKind != SourceKindAuthenticatedREST && manifest.SourceKind != SourceKindSyntheticFixture {
		return errors.New("manifest source kind is invalid")
	}
	if err := validateManifestProvenance(manifest); err != nil {
		return err
	}
	if manifest.TransactionallyConsistent || manifest.CutoffEnforced {
		return errors.New("Phase 1 manifest overstates snapshot guarantees")
	}
	if manifest.Complete && len(manifest.PartialReasons) > 0 {
		return errors.New("complete manifest contains partial reasons")
	}
	if !manifest.Complete && len(manifest.PartialReasons) == 0 {
		return errors.New("partial manifest omits partial reasons")
	}
	if manifest.TotalUncompressedBytes < 1 || manifest.TotalUncompressedBytes > HardMaxBytes {
		return errors.New("manifest byte count is outside the supported bundle bound")
	}
	payloadFiles, err := validateManifestOutputs(manifest)
	if err != nil {
		return err
	}
	checksums, err := parseChecksumFile(filepath.Join(root, "checksums.sha256"))
	if err != nil {
		return err
	}
	expectedFiles := map[string]bool{"manifest.json": true, "checksums.sha256": true}
	for path := range manifest.FileChecksums {
		expectedFiles[path] = true
	}
	if len(manifest.FileChecksums) != len(payloadFiles) {
		return errors.New("manifest file checksum inventory does not match declared outputs")
	}
	for path := range payloadFiles {
		if manifest.FileChecksums[path] == "" {
			return fmt.Errorf("manifest file checksum inventory omits %s", path)
		}
	}
	if len(checksums) != len(manifest.FileChecksums)+1 {
		return errors.New("checksum inventory count does not match the manifest")
	}
	for path, expected := range manifest.FileChecksums {
		if checksums[path] != expected {
			return fmt.Errorf("manifest checksum for %s does not match checksums.sha256", path)
		}
	}
	if _, exists := checksums["manifest.json"]; !exists {
		return errors.New("checksums.sha256 does not cover manifest.json")
	}
	for path, expected := range checksums {
		if !safeBundlePath(path) || path == "checksums.sha256" {
			return errors.New("checksum inventory contains an unsafe or recursive path")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		digest, err := checksumBoundedFile(ctx, filepath.Join(root, filepath.FromSlash(path)), manifest.TotalUncompressedBytes)
		if err != nil {
			return err
		}
		if digest != expected {
			return fmt.Errorf("checksum mismatch for %s", path)
		}
	}
	if err := validateBundleTree(ctx, root, expectedFiles, manifest.TotalUncompressedBytes); err != nil {
		return err
	}

	objectIDs := map[string]map[string]bool{}
	linkRows := map[string][]map[string]any{}
	seenManifestNames := map[string]bool{}
	for _, dataset := range manifest.Datasets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if seenManifestNames[dataset.Name] {
			return fmt.Errorf("manifest repeats dataset %s", dataset.Name)
		}
		seenManifestNames[dataset.Name] = true
		if manifest.OmittedRecordCounts[dataset.Name] != dataset.OmittedRecords || dataset.OmittedRecords < 0 {
			return fmt.Errorf("dataset %s omitted-row count does not match manifest", dataset.Name)
		}
		if dataset.Complete == (dataset.PartialReason != "") {
			return fmt.Errorf("dataset %s has inconsistent completeness metadata", dataset.Name)
		}
		rows, ids, records, err := validateJSONLObjectFile(ctx, root, manifest.ExportID, dataset.Name, dataset.Path, dataset.SchemaPath, dataset.Name == "export_snapshots")
		if err != nil {
			return err
		}
		if rows != dataset.RecordCount || manifest.RecordCounts[dataset.Name] != rows {
			return fmt.Errorf("dataset %s row count does not match manifest", dataset.Name)
		}
		if dataset.Name == "export_snapshots" {
			if err := validateExportSnapshotProvenance(manifest, records); err != nil {
				return err
			}
		}
		objectIDs[dataset.Name] = ids
	}
	for _, link := range manifest.Links {
		if err := ctx.Err(); err != nil {
			return err
		}
		if seenManifestNames[link.Name] {
			return fmt.Errorf("manifest repeats output name %s", link.Name)
		}
		seenManifestNames[link.Name] = true
		if manifest.OmittedRecordCounts[link.Name] != link.OmittedRecords || link.OmittedRecords < 0 {
			return fmt.Errorf("link %s omitted-row count does not match manifest", link.Name)
		}
		if link.Complete == (link.PartialReason != "") {
			return fmt.Errorf("link %s has inconsistent completeness metadata", link.Name)
		}
		rows, _, records, err := validateJSONLLinkFile(ctx, root, manifest.ExportID, link.Name, link.Path, link.SchemaPath)
		if err != nil {
			return err
		}
		if rows != link.RecordCount || manifest.RecordCounts[link.Name] != rows {
			return fmt.Errorf("link %s row count does not match manifest", link.Name)
		}
		linkRows[link.Name] = records
	}
	if len(seenManifestNames) != len(manifest.RecordCounts) || len(seenManifestNames) != len(manifest.OmittedRecordCounts) {
		return errors.New("manifest record_counts contains missing or unexpected outputs")
	}
	return validateLinkEndpointsContext(ctx, objectIDs, linkRows)
}

func validateManifestOutputs(manifest Manifest) (map[string]bool, error) {
	payloadFiles := map[string]bool{"README.md": true}
	seenNames := map[string]bool{}
	incompleteOutput := false
	validate := func(name, path, schemaPath string, link, complete bool, partialReason string, recordCount int) error {
		definition, exists := schemaDefinition(name)
		if !exists || definition.Link != link || definition.Path != path || definition.SchemaPath != schemaPath {
			return fmt.Errorf("manifest output %s is not in the strict output catalog", name)
		}
		if seenNames[name] {
			return fmt.Errorf("manifest repeats output %s", name)
		}
		seenNames[name] = true
		if recordCount < 0 {
			return fmt.Errorf("manifest output %s has a negative row count", name)
		}
		if complete == (partialReason != "") {
			return fmt.Errorf("manifest output %s has inconsistent completeness metadata", name)
		}
		if !complete {
			incompleteOutput = true
		}
		payloadFiles[path] = true
		payloadFiles[schemaPath] = true
		return nil
	}
	for _, dataset := range manifest.Datasets {
		if dataset.PagesFetched < 0 {
			return nil, fmt.Errorf("manifest dataset %s has a negative page count", dataset.Name)
		}
		if err := validate(dataset.Name, dataset.Path, dataset.SchemaPath, false, dataset.Complete, dataset.PartialReason, dataset.RecordCount); err != nil {
			return nil, err
		}
	}
	for _, link := range manifest.Links {
		if err := validate(link.Name, link.Path, link.SchemaPath, true, link.Complete, link.PartialReason, link.RecordCount); err != nil {
			return nil, err
		}
	}
	if len(seenNames) != len(outputSchemaDefinitions) {
		for name := range outputSchemaDefinitions {
			if !seenNames[name] {
				return nil, fmt.Errorf("manifest omits required output %s", name)
			}
		}
		return nil, errors.New("manifest output inventory does not match the strict catalog")
	}
	if manifest.Complete && incompleteOutput {
		return nil, errors.New("complete manifest contains an incomplete output")
	}
	if !manifest.Complete && !incompleteOutput {
		return nil, errors.New("partial manifest does not identify an incomplete output")
	}
	return payloadFiles, nil
}

func validateJSONLObjectFile(ctx context.Context, root, exportID, name, relativePath, schemaPath string, retainRows bool) (int, map[string]bool, []map[string]any, error) {
	return validateJSONL(ctx, root, exportID, name, relativePath, schemaPath, false, retainRows)
}

func validateJSONLLinkFile(ctx context.Context, root, exportID, name, relativePath, schemaPath string) (int, map[string]bool, []map[string]any, error) {
	return validateJSONL(ctx, root, exportID, name, relativePath, schemaPath, true, true)
}

func validateJSONL(ctx context.Context, root, exportID, name, relativePath, schemaPath string, link, retainRows bool) (int, map[string]bool, []map[string]any, error) {
	definition, exists := schemaDefinition(name)
	if !exists || definition.Path != relativePath || definition.SchemaPath != schemaPath || definition.Link != link {
		return 0, nil, nil, fmt.Errorf("%s does not match the supported output catalog", name)
	}
	if !safeBundlePath(relativePath) || !safeBundlePath(schemaPath) {
		return 0, nil, nil, fmt.Errorf("%s has an unsafe path", name)
	}
	schemaBytes, err := readBoundedFile(filepath.Join(root, filepath.FromSlash(schemaPath)), 8<<20)
	if err != nil {
		return 0, nil, nil, err
	}
	expectedSchema, err := marshalSchema(name, definition.Record)
	if err != nil {
		return 0, nil, nil, err
	}
	if !bytes.Equal(schemaBytes, expectedSchema) {
		return 0, nil, nil, fmt.Errorf("schema for %s does not match the strict generated schema", name)
	}
	var schema jsonSchema
	if err := json.Unmarshal(schemaBytes, &schema); err != nil || schema.Type != "object" || schema.AdditionalProperties {
		return 0, nil, nil, fmt.Errorf("schema for %s is invalid or permits additional properties", name)
	}
	file, err := openOwnerOnlyFile(filepath.Join(root, filepath.FromSlash(relativePath)))
	if err != nil {
		return 0, nil, nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), maximumJSONLRecordBytes)
	rows := 0
	ids := map[string]bool{}
	records := []map[string]any{}
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return 0, nil, nil, err
		}
		line := scanner.Bytes()
		if len(line) == 0 || !json.Valid(line) {
			return 0, nil, nil, fmt.Errorf("%s contains an empty or invalid JSONL row", name)
		}
		record, err := decodeRecordObject(line)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("decode %s row: %w", name, err)
		}
		identifier, err := validateRecordMap(name, exportID, schema, record)
		if err != nil {
			return 0, nil, nil, err
		}
		if ids[identifier] {
			return 0, nil, nil, fmt.Errorf("%s contains duplicate primary key %s", name, identifier)
		}
		ids[identifier] = true
		rows++
		if retainRows {
			records = append(records, record)
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, nil, nil, fmt.Errorf("read %s JSONL: %w", name, err)
	}
	return rows, ids, records, nil
}

func validateManifestProvenance(manifest Manifest) error {
	wantBasis := ExportTimeBasisWallClock
	if manifest.SourceKind == SourceKindSyntheticFixture {
		wantBasis = ExportTimeBasisFixtureUpper
	}
	if manifest.ExportTimeBasis != wantBasis {
		return fmt.Errorf("manifest source kind %s requires export_time_basis=%s", manifest.SourceKind, wantBasis)
	}
	timestamps := map[string]string{
		"created_at":          manifest.CreatedAt,
		"export_started_at":   manifest.ExportStartedAt,
		"export_completed_at": manifest.ExportCompletedAt,
		"requested_from":      manifest.RequestedFrom,
		"requested_to":        manifest.RequestedTo,
		"effective_from":      manifest.EffectiveFrom,
		"effective_to":        manifest.EffectiveTo,
	}
	parsed := make(map[string]time.Time, len(timestamps))
	for name, value := range timestamps {
		if !strings.HasSuffix(value, "Z") {
			return fmt.Errorf("manifest %s is not a UTC timestamp", name)
		}
		instant, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return fmt.Errorf("manifest %s is not an RFC3339 timestamp", name)
		}
		parsed[name] = instant
	}
	if !parsed["created_at"].Equal(parsed["export_completed_at"]) || parsed["export_started_at"].After(parsed["export_completed_at"]) {
		return errors.New("manifest export timestamps are internally inconsistent")
	}
	if !parsed["requested_from"].Before(parsed["requested_to"]) {
		return errors.New("manifest requested interval must be non-empty and ordered")
	}
	if !parsed["effective_from"].Equal(parsed["requested_from"]) || !parsed["effective_to"].Equal(parsed["requested_to"]) {
		return errors.New("Phase 1 manifest effective interval must equal the requested interval")
	}
	if manifest.SourceKind == SourceKindSyntheticFixture {
		upper := parsed["requested_to"]
		for _, name := range []string{"created_at", "export_started_at", "export_completed_at"} {
			if !parsed[name].Equal(upper) {
				return fmt.Errorf("synthetic manifest %s must equal requested_to under %s", name, ExportTimeBasisFixtureUpper)
			}
		}
	}
	return nil
}

func validateExportSnapshotProvenance(manifest Manifest, records []map[string]any) error {
	if len(records) != 1 {
		return fmt.Errorf("export_snapshots contains %d rows; expected exactly 1", len(records))
	}
	record := records[0]
	stringFields := map[string]string{
		"source_kind":           manifest.SourceKind,
		"export_time_basis":     manifest.ExportTimeBasis,
		"requested_from":        manifest.RequestedFrom,
		"requested_to":          manifest.RequestedTo,
		"effective_from":        manifest.EffectiveFrom,
		"effective_to":          manifest.EffectiveTo,
		"privacy_mode":          manifest.PrivacyMode,
		"source_server_version": manifest.SourceServerVersion,
		"source_api_version":    manifest.SourceAPIVersion,
	}
	for field, expected := range stringFields {
		if record[field] != expected {
			return fmt.Errorf("export_snapshots field %s does not match manifest", field)
		}
	}
	boolFields := map[string]bool{
		"complete":                   manifest.Complete,
		"transactionally_consistent": manifest.TransactionallyConsistent,
		"cutoff_enforced":            manifest.CutoffEnforced,
	}
	for field, expected := range boolFields {
		if record[field] != expected {
			return fmt.Errorf("export_snapshots field %s does not match manifest", field)
		}
	}
	if record["created_at"] != manifest.ExportStartedAt {
		return errors.New("export_snapshots created_at does not match manifest export_started_at")
	}
	countFields := map[string]string{
		"asset_count":         "assets",
		"flow_count":          "flows",
		"alert_count":         "alerts",
		"investigation_count": "investigations",
		"evidence_count":      "investigation_evidence",
		"scan_count":          "scans",
		"sensor_count":        "sensors",
		"domain_count":        "domains",
	}
	for field, output := range countFields {
		number, ok := record[field].(json.Number)
		count, err := strconv.Atoi(string(number))
		if !ok || err != nil || count != manifest.RecordCounts[output] {
			return fmt.Errorf("export_snapshots field %s does not match manifest record count", field)
		}
	}
	warningNumber, ok := record["warning_count"].(json.Number)
	warningCount, err := strconv.Atoi(string(warningNumber))
	if !ok || err != nil || warningCount != len(manifest.Warnings) {
		return errors.New("export_snapshots field warning_count does not match manifest warnings")
	}
	return nil
}

func validateRecordMap(name, exportID string, schema jsonSchema, record map[string]any) (string, error) {
	for key, value := range record {
		property, allowed := schema.Properties[key]
		if !allowed {
			return "", fmt.Errorf("%s contains non-allowlisted field %s", name, key)
		}
		switch value.(type) {
		case map[string]any, []any:
			return "", fmt.Errorf("%s field %s is not flat", name, key)
		}
		if err := validateSchemaValue(name, key, property, value); err != nil {
			return "", err
		}
	}
	for _, required := range schema.Required {
		if _, exists := record[required]; !exists {
			return "", fmt.Errorf("%s omits required field %s", name, required)
		}
	}
	if record["schema_version"] != BundleSchemaVersion || record["export_id"] != exportID {
		return "", fmt.Errorf("%s row has mismatched schema_version or export_id", name)
	}
	identifier, ok := record["id"].(string)
	if !ok || identifier == "" {
		return "", fmt.Errorf("%s row has no primary key", name)
	}
	sourceID, ok := record["source_record_id"].(string)
	if !ok || sourceID == "" {
		return "", fmt.Errorf("%s row has no pseudonymous source_record_id", name)
	}
	if sourceID != identifier {
		return "", fmt.Errorf("%s row source_record_id does not match its pseudonymous primary key", name)
	}
	return identifier, nil
}

func validateSchemaValue(output, field string, property schemaProperty, value any) error {
	switch property.Type {
	case "string":
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s field %s is not a string", output, field)
		}
		if property.Pattern != "" && !strictPseudonymPattern.MatchString(text) {
			return fmt.Errorf("%s field %s is not a strict pseudonym", output, field)
		}
		if property.Format == "date-time" {
			if !strings.HasSuffix(text, "Z") {
				return fmt.Errorf("%s field %s is not a UTC timestamp", output, field)
			}
			if _, err := time.Parse(time.RFC3339Nano, text); err != nil {
				return fmt.Errorf("%s field %s is not an RFC3339 timestamp", output, field)
			}
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("%s field %s is not a boolean", output, field)
		}
	case "integer":
		number, ok := value.(json.Number)
		if !ok || !validInteger(number.String()) {
			return fmt.Errorf("%s field %s is not an integer", output, field)
		}
	case "number":
		number, ok := value.(json.Number)
		if !ok {
			return fmt.Errorf("%s field %s is not a number", output, field)
		}
		if _, err := strconv.ParseFloat(number.String(), 64); err != nil {
			return fmt.Errorf("%s field %s is not a finite number", output, field)
		}
	default:
		return fmt.Errorf("%s field %s uses an unsupported schema type", output, field)
	}
	return nil
}

func validInteger(value string) bool {
	if value == "" || strings.ContainsAny(value, ".eE") {
		return false
	}
	integer := new(big.Int)
	_, ok := integer.SetString(value, 10)
	return ok
}

func decodeRecordObject(encoded []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var record map[string]any
	if err := decoder.Decode(&record); err != nil {
		return nil, err
	}
	if record == nil {
		return nil, errors.New("record is not an object")
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, err
	}
	return record, nil
}

func validateLinkEndpointsContext(ctx context.Context, objects map[string]map[string]bool, links map[string][]map[string]any) error {
	types := map[string][2]string{
		"sensor_observed_flow":            {"sensors", "flows"},
		"asset_participated_in_flow":      {"assets", "flows"},
		"flow_attributed_to_domain":       {"flows", "domains"},
		"asset_has_alert":                 {"assets", "alerts"},
		"investigation_contains_evidence": {"investigations", "investigation_evidence"},
	}
	for name, records := range links {
		if err := ctx.Err(); err != nil {
			return err
		}
		endpoints, exists := types[name]
		if !exists {
			return fmt.Errorf("unsupported relationship file %s", name)
		}
		for _, record := range records {
			if err := ctx.Err(); err != nil {
				return err
			}
			sourceID, sourceOK := record["source_object_id"].(string)
			targetID, targetOK := record["target_object_id"].(string)
			if !sourceOK || !targetOK || !objects[endpoints[0]][sourceID] || !objects[endpoints[1]][targetID] {
				return fmt.Errorf("%s contains a dangling relationship", name)
			}
		}
	}
	return nil
}

func parseChecksumFile(path string) (map[string]string, error) {
	file, err := openOwnerOnlyFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(io.LimitReader(file, 8<<20))
	checksums := map[string]string{}
	for scanner.Scan() {
		line := scanner.Text()
		digest, relativePath, found := strings.Cut(line, "  ")
		if !found || len(digest) != sha256.Size*2 || !safeBundlePath(relativePath) {
			return nil, errors.New("checksums.sha256 contains a malformed line")
		}
		decoded, err := hex.DecodeString(digest)
		if err != nil || len(decoded) != sha256.Size || checksums[relativePath] != "" {
			return nil, errors.New("checksums.sha256 contains an invalid or duplicate digest")
		}
		checksums[relativePath] = digest
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("read checksums.sha256")
	}
	return checksums, nil
}

func checksumBoundedFile(ctx context.Context, path string, maximum int64) (string, error) {
	file, err := openOwnerOnlyFile(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	written, err := io.Copy(digest, io.LimitReader(contextReader{Context: ctx, Reader: file}, maximum+1))
	if err != nil || written > maximum {
		return "", fmt.Errorf("bundle file %s is unreadable or oversized", filepath.Base(path))
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

type contextReader struct {
	Context context.Context
	Reader  io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	if err := reader.Context.Err(); err != nil {
		return 0, err
	}
	return reader.Reader.Read(buffer)
}

func validateBundleTree(ctx context.Context, root string, expectedFiles map[string]bool, expectedBytes int64) error {
	allowedDirectories := map[string]bool{".": true, "objects": true, "links": true, "schemas": true}
	seenFiles := map[string]bool{}
	var total int64
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("bundle contains a symbolic link")
		}
		if entry.IsDir() {
			if !allowedDirectories[relative] || info.Mode().Perm()&0o077 != 0 {
				return fmt.Errorf("bundle contains unexpected or broadly readable directory %s", relative)
			}
			return nil
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !expectedFiles[relative] {
			return fmt.Errorf("bundle contains unexpected or broadly readable file %s", relative)
		}
		seenFiles[relative] = true
		total += info.Size()
		if total > HardMaxBytes {
			return errors.New("bundle exceeds the hard byte bound")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(seenFiles) != len(expectedFiles) {
		return errors.New("bundle is missing one or more manifest files")
	}
	if total != expectedBytes {
		return fmt.Errorf("bundle byte count=%d does not match manifest=%d", total, expectedBytes)
	}
	return nil
}

func openOwnerOnlyFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("bundle file %s is missing, unsafe, or not owner-only", filepath.Base(path))
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open bundle file %s", filepath.Base(path))
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, fmt.Errorf("bundle file %s changed while opening", filepath.Base(path))
	}
	return file, nil
}

func readBoundedFile(path string, maximum int64) ([]byte, error) {
	file, err := openOwnerOnlyFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return nil, fmt.Errorf("bundle file %s is unreadable or oversized", filepath.Base(path))
	}
	return data, nil
}

func safeBundlePath(path string) bool {
	if path == "" || strings.Contains(path, `\`) || filepath.IsAbs(path) {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(path)))
	return clean == path && clean != "." && !strings.HasPrefix(clean, "../")
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}
