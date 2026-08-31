package foundrylab

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndLoadKeyUseCanonicalPrivateFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	firstParent := filepath.Join(root, "new-private", "nested")
	firstPath := filepath.Join(firstParent, "foundry-lab.key")
	if err := GenerateKey(firstPath); err != nil {
		t.Fatal(err)
	}

	if info, err := os.Stat(root); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0o755 {
		t.Fatalf("existing ancestor mode=%o want=755", info.Mode().Perm())
	}
	for _, directory := range []string{filepath.Join(root, "new-private"), firstParent} {
		info, err := os.Lstat(directory)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 {
			t.Fatalf("created directory is not a real 0700 directory: mode=%v", info.Mode())
		}
	}
	info, err := os.Lstat(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != pseudonymKeyFileBytes {
		t.Fatalf("generated key metadata=%v size=%d", info.Mode(), info.Size())
	}
	encoded, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	assertCanonicalKeyEncoding(t, encoded)

	loaded, err := LoadKey(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, pseudonymKeyBytes)
	if _, err := hex.Decode(want, encoded[:pseudonymKeyBytes*2]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded, want) {
		t.Fatal("loaded key does not match the canonical file")
	}
	if _, err := NewPseudonymizer(loaded); err != nil {
		t.Fatalf("generated key is not accepted by pseudonymizer: %v", err)
	}

	beforeOverwriteAttempt := append([]byte(nil), encoded...)
	if err := GenerateKey(firstPath); err == nil {
		t.Fatal("key generation overwrote an existing key")
	}
	afterOverwriteAttempt, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterOverwriteAttempt, beforeOverwriteAttempt) {
		t.Fatal("failed overwrite attempt changed the existing key")
	}

	secondPath := filepath.Join(root, "second.key")
	if err := GenerateKey(secondPath); err != nil {
		t.Fatal(err)
	}
	second, err := LoadKey(secondPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(loaded, second) {
		t.Fatal("independent key generations produced identical key material")
	}
}

func TestGenerateKeyRefusesExistingFilesDirectoriesAndSymlinks(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "existing.key")
	original := []byte("do-not-overwrite-existing-content")
	if err := os.WriteFile(existing, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKey(existing); err == nil {
		t.Fatal("generation replaced an existing regular file")
	}
	if current, err := os.ReadFile(existing); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(current, original) {
		t.Fatal("existing file content changed")
	}

	existingDirectory := filepath.Join(root, "existing-directory")
	if err := os.Mkdir(existingDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKey(existingDirectory); err == nil {
		t.Fatal("generation replaced an existing directory")
	}

	target := filepath.Join(root, "symlink-target")
	if err := os.WriteFile(target, original, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "key-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKey(link); err == nil {
		t.Fatal("generation followed an existing key symlink")
	}
	if current, err := os.ReadFile(target); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(current, original) {
		t.Fatal("symlink target content changed")
	}
}

func TestKeyOperationsRejectSymlinksInAnyManagedParentComponent(t *testing.T) {
	root := t.TempDir()
	realParent := filepath.Join(root, "real-parent")
	realNested := filepath.Join(realParent, "nested")
	if err := os.MkdirAll(realNested, 0o700); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(root, "linked-parent")
	if err := os.Symlink(realParent, parentLink); err != nil {
		t.Fatal(err)
	}

	generatedThroughLink := filepath.Join(parentLink, "nested", "generated.key")
	if err := GenerateKey(generatedThroughLink); err == nil {
		t.Fatal("generation followed an intermediate parent symlink")
	}
	if _, err := os.Lstat(filepath.Join(realNested, "generated.key")); !os.IsNotExist(err) {
		t.Fatalf("generation wrote through a parent symlink: %v", err)
	}

	realKey := filepath.Join(realNested, "real.key")
	writeCanonicalTestKey(t, realKey, 0o600, byte('a'))
	if _, err := LoadKey(filepath.Join(parentLink, "nested", "real.key")); err == nil {
		t.Fatal("loading followed an intermediate parent symlink")
	}
	directLink := filepath.Join(root, "direct-key-link")
	if err := os.Symlink(realKey, directLink); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(directLink); err == nil {
		t.Fatal("loading followed a direct key symlink")
	}
}

func TestLoadKeyRequiresCanonicalEncoding(t *testing.T) {
	root := t.TempDir()
	tests := []struct {
		name     string
		contents []byte
	}{
		{name: "uppercase hex", contents: []byte(strings.Repeat("AB", pseudonymKeyBytes) + "\n")},
		{name: "invalid lowercase hex", contents: []byte(strings.Repeat("a", pseudonymKeyBytes*2-1) + "g\n")},
		{name: "missing newline", contents: []byte(strings.Repeat("a", pseudonymKeyBytes*2))},
		{name: "extra newline", contents: []byte(strings.Repeat("a", pseudonymKeyBytes*2) + "\n\n")},
		{name: "CRLF", contents: []byte(strings.Repeat("a", pseudonymKeyBytes*2) + "\r\n")},
		{name: "too short", contents: []byte(strings.Repeat("a", pseudonymKeyBytes*2-1) + "\n")},
		{name: "leading space with canonical size", contents: []byte(" " + strings.Repeat("a", pseudonymKeyBytes*2-1) + "\n")},
		{name: "trailing space with canonical size", contents: []byte(strings.Repeat("a", pseudonymKeyBytes*2-1) + " \n")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(root, strings.ReplaceAll(test.name, " ", "-")+".key")
			if err := os.WriteFile(path, test.contents, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadKey(path); err == nil {
				t.Fatal("accepted a non-canonical key file")
			}
		})
	}

	directory := filepath.Join(root, "directory.key")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(directory); err == nil {
		t.Fatal("accepted a directory as a key file")
	}
}

func TestLoadKeyRequiresOwnerOnlyNonExecutablePermissions(t *testing.T) {
	root := t.TempDir()
	tests := []struct {
		mode os.FileMode
		ok   bool
	}{
		{mode: 0o600, ok: true},
		{mode: 0o400, ok: true},
		{mode: 0o644},
		{mode: 0o640},
		{mode: 0o604},
		{mode: 0o601},
		{mode: 0o700},
		{mode: 0o500},
		{mode: 0o200},
		{mode: 0o000},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("%04o", test.mode), func(t *testing.T) {
			path := filepath.Join(root, fmt.Sprintf("mode-%04o.key", test.mode))
			writeCanonicalTestKey(t, path, test.mode, byte('b'))
			loaded, err := LoadKey(path)
			if test.ok && err != nil {
				t.Fatalf("owner-only mode %04o was rejected: %v", test.mode, err)
			}
			if !test.ok && err == nil {
				t.Fatalf("unsafe mode %04o was accepted", test.mode)
			}
			if test.ok && len(loaded) != pseudonymKeyBytes {
				t.Fatalf("loaded key length=%d", len(loaded))
			}
			_ = os.Chmod(path, 0o600)
		})
	}
}

func TestLoadKeyReturnsIndependentKeyCopies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "copy.key")
	writeCanonicalTestKey(t, path, 0o600, byte('c'))
	first, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	first[0] ^= 0xff
	second, err := LoadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if first[0] == second[0] || second[0] != 0xcc {
		t.Fatal("mutating one loaded key changed a later load")
	}
}

func TestKeyErrorsDoNotLeakPathsOrContents(t *testing.T) {
	root := t.TempDir()
	canaryName := "DO-NOT-REPORT-7f31c2e4.key"
	path := filepath.Join(root, canaryName)
	contents := strings.Repeat("D", pseudonymKeyBytes*2) + "\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadKey(path)
	assertKeyErrorIsOpaque(t, err, path, canaryName, strings.TrimSpace(contents))

	missingName := "MISSING-CANARY-9982.key"
	missingPath := filepath.Join(root, missingName)
	_, err = LoadKey(missingPath)
	assertKeyErrorIsOpaque(t, err, missingPath, missingName)

	blockingName := "BLOCKING-PARENT-CANARY"
	blockingParent := filepath.Join(root, blockingName)
	if err := os.WriteFile(blockingParent, []byte("parent-canary-contents"), 0o600); err != nil {
		t.Fatal(err)
	}
	blockedPath := filepath.Join(blockingParent, "nested", "NEW-KEY-CANARY.key")
	err = GenerateKey(blockedPath)
	assertKeyErrorIsOpaque(t, err, blockedPath, blockingName, "parent-canary-contents")
}

func assertCanonicalKeyEncoding(t *testing.T, encoded []byte) {
	t.Helper()
	if len(encoded) != pseudonymKeyFileBytes || encoded[len(encoded)-1] != '\n' {
		t.Fatalf("key encoding length/newline is not canonical: %q", encoded)
	}
	for _, character := range encoded[:len(encoded)-1] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			t.Fatalf("key encoding is not lowercase hexadecimal: %q", encoded)
		}
	}
}

func writeCanonicalTestKey(t *testing.T, path string, mode os.FileMode, digit byte) {
	t.Helper()
	contents := append(bytes.Repeat([]byte{digit}, pseudonymKeyBytes*2), '\n')
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func assertKeyErrorIsOpaque(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("operation unexpectedly succeeded")
	}
	for _, value := range forbidden {
		if value != "" && strings.Contains(err.Error(), value) {
			t.Fatalf("error leaked protected path or key content: %q", err)
		}
	}
}
