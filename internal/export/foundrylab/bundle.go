package foundrylab

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func writeBundle(ctx context.Context, options Options, manifest Manifest, built builtBundle) (int64, error) {
	destination := filepath.Clean(options.OutputDir)
	parent := filepath.Dir(destination)
	parentInfo, err := ensureKeyParent(parent)
	if err != nil {
		return 0, errors.New("prepare private export parent directory")
	}
	canonicalParent, err := canonicalKeyParent(parent)
	if err != nil {
		return 0, errors.New("prepare private export parent directory")
	}
	parent = canonicalParent
	destination = filepath.Join(parent, filepath.Base(destination))
	if !sameKeyParent(parent, parentInfo) {
		return 0, errors.New("export parent directory changed during preparation")
	}
	if err := inspectDestination(destination, options.Force); err != nil {
		return 0, err
	}
	stage, err := os.MkdirTemp(parent, "."+filepath.Base(destination)+".tmp-*")
	if err != nil {
		return 0, errors.New("create temporary export directory")
	}
	stageInfo, statErr := os.Lstat(stage)
	if statErr != nil || !isRealDirectory(stageInfo) {
		removeOwnedDirectory(stage, stageInfo)
		return 0, errors.New("temporary export directory is unsafe")
	}
	// #nosec G302 -- private directories require owner execute permission for traversal.
	if err := os.Chmod(stage, 0o700); err != nil {
		removeOwnedDirectory(stage, stageInfo)
		return 0, errors.New("protect temporary export directory")
	}
	if !sameKeyParent(parent, parentInfo) {
		removeOwnedDirectory(stage, stageInfo)
		return 0, errors.New("export parent directory changed after staging")
	}
	committed := false
	defer func() {
		if !committed {
			removeOwnedDirectory(stage, stageInfo)
		}
	}()
	for _, directory := range []string{"objects", "links", "schemas"} {
		if err := os.Mkdir(filepath.Join(stage, directory), 0o700); err != nil {
			return 0, fmt.Errorf("create bundle %s directory", directory)
		}
	}
	if err := validateBuiltRecordsContext(ctx, manifest.ExportID, built); err != nil {
		return 0, err
	}

	checksums := map[string]string{}
	var payloadBytes int64
	writePayload := func(path string, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int64(len(data)) > options.MaxBytes-payloadBytes {
			return fmt.Errorf("bundle exceeds the configured %d-byte output limit", options.MaxBytes)
		}
		if err := writeExclusiveFile(filepath.Join(stage, filepath.FromSlash(path)), data); err != nil {
			return err
		}
		digest := sha256.Sum256(data)
		checksums[path] = hex.EncodeToString(digest[:])
		payloadBytes += int64(len(data))
		return nil
	}
	for _, file := range built.Files {
		written, digest, err := writeExclusiveJSONL(ctx, filepath.Join(stage, filepath.FromSlash(file.Path)), file.Records, options.MaxBytes-payloadBytes)
		if err != nil {
			return 0, fmt.Errorf("encode %s: %w", file.Name, err)
		}
		checksums[file.Path] = digest
		payloadBytes += written
		schema, err := marshalSchema(file.Name, file.SchemaRecord)
		if err != nil {
			return 0, err
		}
		if err := writePayload(file.SchemaPath, schema); err != nil {
			return 0, err
		}
	}
	readme := bundleREADME(manifest)
	if err := writePayload("README.md", readme); err != nil {
		return 0, err
	}
	manifest.FileChecksums = cloneStrings(checksums)
	manifestBytes, checksumBytes, totalBytes, err := finalizeManifest(manifest, payloadBytes, checksums)
	if err != nil {
		return 0, err
	}
	if totalBytes > options.MaxBytes {
		return 0, fmt.Errorf("bundle requires %d bytes and exceeds the configured %d-byte output limit", totalBytes, options.MaxBytes)
	}
	if err := writeExclusiveFile(filepath.Join(stage, "manifest.json"), manifestBytes); err != nil {
		return 0, err
	}
	if err := writeExclusiveFile(filepath.Join(stage, "checksums.sha256"), checksumBytes); err != nil {
		return 0, err
	}
	if err := syncBundleDirectories(stage); err != nil {
		return 0, err
	}
	if err := validateBundle(ctx, stage); err != nil {
		return 0, fmt.Errorf("validate completed bundle: %w", err)
	}
	if options.validateStagedBundle != nil {
		if err := options.validateStagedBundle(stage); err != nil {
			return 0, fmt.Errorf("validate staged bundle: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := installBundle(stage, destination, options.Force, stageInfo, parentInfo); err != nil {
		return 0, err
	}
	committed = true
	return totalBytes, nil
}

func inspectDestination(destination string, force bool) error {
	info, err := os.Lstat(destination)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("inspect export destination")
	}
	if !isRealDirectory(info) {
		return errors.New("export destination must be a real directory")
	}
	directory, err := os.Open(destination)
	if err != nil {
		return errors.New("inspect export destination")
	}
	entries, readErr := directory.Readdirnames(1)
	closeErr := directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return errors.New("inspect export destination")
	}
	if closeErr != nil {
		return errors.New("inspect export destination")
	}
	if len(entries) > 0 && !force {
		return errors.New("export destination is non-empty; use --force to replace it")
	}
	return nil
}

func writeExclusiveJSONL(ctx context.Context, path string, records []any, maximum int64) (int64, string, error) {
	if maximum < 0 {
		return 0, "", errors.New("bundle exceeds the configured byte output limit")
	}
	file, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", fmt.Errorf("create bundle file %s", filepath.Base(path))
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return 0, "", fmt.Errorf("protect bundle file %s", filepath.Base(path))
	}
	digest := sha256.New()
	writer := io.MultiWriter(file, digest)
	var total int64
	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			return 0, "", err
		}
		if strings.ContainsAny(string(encoded), "\r\n") || !json.Valid(encoded) {
			return 0, "", errors.New("JSONL record is not one valid JSON object")
		}
		recordBytes := int64(len(encoded)) + 1
		if recordBytes > maximum-total {
			return 0, "", errors.New("bundle exceeds the configured byte output limit")
		}
		if written, err := writer.Write(encoded); err != nil || written != len(encoded) {
			return 0, "", fmt.Errorf("write bundle file %s", filepath.Base(path))
		}
		if written, err := writer.Write([]byte{'\n'}); err != nil || written != 1 {
			return 0, "", fmt.Errorf("write bundle file %s", filepath.Base(path))
		}
		total += recordBytes
	}
	if err := file.Sync(); err != nil {
		return 0, "", fmt.Errorf("sync bundle file %s", filepath.Base(path))
	}
	if err := file.Close(); err != nil {
		closed = true
		return 0, "", fmt.Errorf("close bundle file %s", filepath.Base(path))
	}
	closed = true
	return total, hex.EncodeToString(digest.Sum(nil)), nil
}

func writeExclusiveFile(path string, data []byte) error {
	file, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create bundle file %s", filepath.Base(path))
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return fmt.Errorf("protect bundle file %s", filepath.Base(path))
	}
	if written, err := file.Write(data); err != nil || written != len(data) {
		return fmt.Errorf("write bundle file %s", filepath.Base(path))
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync bundle file %s", filepath.Base(path))
	}
	if err := file.Close(); err != nil {
		closed = true
		return fmt.Errorf("close bundle file %s", filepath.Base(path))
	}
	closed = true
	return nil
}

func finalizeManifest(manifest Manifest, payloadBytes int64, payloadChecksums map[string]string) ([]byte, []byte, int64, error) {
	var total int64
	for iteration := 0; iteration < 16; iteration++ {
		manifest.TotalUncompressedBytes = total
		encoded, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return nil, nil, 0, fmt.Errorf("encode manifest: %w", err)
		}
		encoded = append(encoded, '\n')
		manifestDigest := sha256.Sum256(encoded)
		allChecksums := cloneStrings(payloadChecksums)
		allChecksums["manifest.json"] = hex.EncodeToString(manifestDigest[:])
		checksumDocument := marshalChecksums(allChecksums)
		candidate := payloadBytes + int64(len(encoded)) + int64(len(checksumDocument))
		if candidate == total {
			return encoded, checksumDocument, candidate, nil
		}
		total = candidate
	}
	return nil, nil, 0, errors.New("bundle byte count did not stabilize")
}

func marshalChecksums(checksums map[string]string) []byte {
	paths := make([]string, 0, len(checksums))
	for path := range checksums {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var output strings.Builder
	for _, path := range paths {
		fmt.Fprintf(&output, "%s  %s\n", checksums[path], path)
	}
	return []byte(output.String())
}

func cloneStrings(values map[string]string) map[string]string {
	copy := make(map[string]string, len(values))
	for key, value := range values {
		copy[key] = value
	}
	return copy
}

func bundleREADME(manifest Manifest) []byte {
	sourceDescription := `This is an experimental, read-only, strict-mode snapshot produced through the
authenticated Overwatch REST API.`
	if manifest.SourceKind == SourceKindSyntheticFixture {
		sourceDescription = `This is an experimental, read-only, strict-mode snapshot produced offline from
an explicitly synthetic fixture. No Overwatch runtime or Foundry service was
contacted, and fixture-declared source versions are synthetic test metadata.`
	}
	return []byte(fmt.Sprintf(`# Overwatch Foundry Lab snapshot

Export ID: %s
Source kind: %s
Export time basis: %s

%s Upload its JSONL files manually to a dedicated Foundry project. It is not a
live integration and contains no Foundry credentials.

The manifest is authoritative for completeness, unsupported datasets, projection
limits, and provenance. This bundle is not transactionally consistent and the
source API did not enforce a shared upper cutoff.

Even strict-mode Overwatch exports contain timestamps, behavioral relationships,
ports, traffic volumes, security findings, and pseudonymous network structure.
They remain sensitive security telemetry and must not be treated as harmless demo
data.

Do not configure Actions, webhooks, writeback, or a connection back to Overwatch.
Delete the uploaded datasets and Ontology objects when the experiment ends.
`, manifest.ExportID, manifest.SourceKind, manifest.ExportTimeBasis, sourceDescription))
}

func syncBundleDirectories(root string) error {
	for _, path := range []string{filepath.Join(root, "objects"), filepath.Join(root, "links"), filepath.Join(root, "schemas"), root} {
		directory, err := os.Open(path)
		if err != nil {
			return errors.New("open bundle directory for sync")
		}
		if err := directory.Sync(); err != nil {
			_ = directory.Close()
			return errors.New("sync bundle directory")
		}
		if err := directory.Close(); err != nil {
			return errors.New("close bundle directory")
		}
	}
	return nil
}

func installBundle(stage, destination string, force bool, stageInfo, parentInfo os.FileInfo) error {
	parent := filepath.Dir(destination)
	if !sameKeyParent(parent, parentInfo) {
		return errors.New("export parent directory changed before installation")
	}
	backup := ""
	var backupInfo os.FileInfo
	if info, err := os.Lstat(destination); err == nil {
		if !isRealDirectory(info) {
			return errors.New("export destination changed into an unsafe path")
		}
		if !force {
			directory, openErr := os.Open(destination)
			if openErr != nil {
				return errors.New("reinspect export destination")
			}
			entries, readErr := directory.Readdirnames(1)
			_ = directory.Close()
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return errors.New("reinspect export destination")
			}
			if len(entries) > 0 {
				return errors.New("export destination became non-empty before installation")
			}
		}
		var err error
		backup, err = unusedSiblingPath(parent, "."+filepath.Base(destination)+".previous-")
		if err != nil {
			return err
		}
		if err := os.Rename(destination, backup); err != nil {
			return errors.New("stage previous export destination")
		}
		backupInfo = info
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("reinspect export destination")
	}
	restore := func() error {
		if backup != "" {
			if !sameKeyParent(parent, parentInfo) {
				return errors.New("export parent directory changed before restoring the prior destination")
			}
			if err := os.Rename(backup, destination); err != nil {
				return errors.New("restore previous export destination")
			}
		}
		return nil
	}
	if !sameKeyParent(parent, parentInfo) {
		return failureWithRollback("export parent directory changed before final rename", restore)
	}
	if err := os.Rename(stage, destination); err != nil {
		return failureWithRollback("atomically install completed export bundle", restore)
	}
	installed, err := os.Lstat(destination)
	if err != nil || stageInfo == nil || !os.SameFile(stageInfo, installed) || !isRealDirectory(installed) || !sameKeyParent(parent, parentInfo) {
		return failureWithRollback("verify atomically installed export bundle", func() error {
			return rollbackInstalledBundle(stage, destination, stageInfo, parent, parentInfo, restore)
		})
	}
	rollback := func() error {
		return rollbackInstalledBundle(stage, destination, stageInfo, parent, parentInfo, restore)
	}
	parentDirectory, err := os.Open(parent)
	if err != nil {
		return failureWithRollback("open export parent after installation", rollback)
	}
	if err := parentDirectory.Sync(); err != nil {
		_ = parentDirectory.Close()
		return failureWithRollback("sync installed export bundle", rollback)
	}
	if err := parentDirectory.Close(); err != nil {
		return failureWithRollback("close export parent after installation", rollback)
	}
	if !sameKeyParent(parent, parentInfo) {
		return failureWithRollback("export parent directory changed after installation", rollback)
	}
	if backup != "" {
		if !removeOwnedDirectory(backup, backupInfo) {
			return errors.New("completed export installed but prior destination backup could not be removed")
		}
		parentDirectory, err = os.Open(parent)
		if err != nil {
			return errors.New("open export parent after replacing prior destination")
		}
		if err := parentDirectory.Sync(); err != nil {
			_ = parentDirectory.Close()
			return errors.New("sync replacement export destination")
		}
		if err := parentDirectory.Close(); err != nil {
			return errors.New("close export parent after replacement")
		}
	}
	return nil
}

func rollbackInstalledBundle(stage, destination string, stageInfo os.FileInfo, parent string, parentInfo os.FileInfo, restore func() error) error {
	if !sameKeyParent(parent, parentInfo) {
		return errors.New("export parent directory changed before rollback")
	}
	installed, err := os.Lstat(destination)
	if err != nil || stageInfo == nil || !os.SameFile(stageInfo, installed) || !isRealDirectory(installed) {
		return errors.New("installed export destination changed before rollback")
	}
	if err := os.Rename(destination, stage); err != nil {
		return errors.New("remove uncommitted export destination")
	}
	return restore()
}

func failureWithRollback(message string, rollback func() error) error {
	if err := rollback(); err != nil {
		return fmt.Errorf("%s; rollback failed: %w", message, err)
	}
	return errors.New(message)
}

func removeOwnedDirectory(path string, expected os.FileInfo) bool {
	if expected == nil || !isRealDirectory(expected) {
		return false
	}
	current, err := os.Lstat(path)
	if err != nil || !isRealDirectory(current) || !os.SameFile(expected, current) {
		return false
	}
	return os.RemoveAll(path) == nil
}

func unusedSiblingPath(parent, prefix string) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		random := make([]byte, 8)
		if _, err := rand.Read(random); err != nil {
			return "", errors.New("generate temporary export path")
		}
		candidate := filepath.Join(parent, prefix+hex.EncodeToString(random))
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
	}
	return "", errors.New("allocate temporary export path")
}
