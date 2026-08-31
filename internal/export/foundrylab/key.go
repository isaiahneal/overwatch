package foundrylab

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const pseudonymKeyFileBytes = pseudonymKeyBytes*2 + 1

var (
	errInvalidKeyPath      = errors.New("pseudonym key path is invalid")
	errUnsafeKeyParent     = errors.New("pseudonym key parent is not a real directory")
	errKeyAlreadyExists    = errors.New("pseudonym key file already exists")
	errCreateKeyParent     = errors.New("could not create private pseudonym key directory")
	errGenerateKeyMaterial = errors.New("could not generate pseudonym key material")
	errCreateKeyFile       = errors.New("could not create pseudonym key file")
	errWriteKeyFile        = errors.New("could not write pseudonym key file")
	errInvalidKeyFile      = errors.New("pseudonym key file must be a canonical owner-only regular file")
	errReadKeyFile         = errors.New("could not read pseudonym key file")
)

// GenerateKey creates a new 256-bit pseudonym key as 64 lowercase hexadecimal
// characters followed by one newline. It never replaces an existing path.
func GenerateKey(path string) error {
	clean, err := cleanKeyPath(path)
	if err != nil {
		return err
	}
	parent := filepath.Dir(clean)
	parentInfo, err := ensureKeyParent(parent)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(clean); err == nil {
		return errKeyAlreadyExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return errCreateKeyFile
	}

	file, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return errKeyAlreadyExists
		}
		return errCreateKeyFile
	}
	closed := false
	committed := false
	createdInfo, statErr := file.Stat()
	defer func() {
		if !closed {
			_ = file.Close()
		}
		if !committed {
			removeSameFile(clean, createdInfo)
		}
	}()
	if statErr != nil || createdInfo == nil || !createdInfo.Mode().IsRegular() {
		return errCreateKeyFile
	}
	if !sameKeyParent(parent, parentInfo) {
		return errUnsafeKeyParent
	}
	if err := file.Chmod(0o600); err != nil {
		return errWriteKeyFile
	}

	var key [pseudonymKeyBytes]byte
	defer clear(key[:])
	if _, err := rand.Read(key[:]); err != nil {
		return errGenerateKeyMaterial
	}
	var encoded [pseudonymKeyFileBytes]byte
	defer clear(encoded[:])
	hex.Encode(encoded[:pseudonymKeyBytes*2], key[:])
	encoded[len(encoded)-1] = '\n'
	if written, err := file.Write(encoded[:]); err != nil || written != len(encoded) {
		return errWriteKeyFile
	}
	if err := file.Sync(); err != nil {
		return errWriteKeyFile
	}
	if err := file.Close(); err != nil {
		closed = true
		return errWriteKeyFile
	}
	closed = true

	installedInfo, err := os.Lstat(clean)
	if err != nil || !os.SameFile(createdInfo, installedInfo) || !validGeneratedKeyFile(installedInfo) {
		return errWriteKeyFile
	}
	if !sameKeyParent(parent, parentInfo) {
		return errUnsafeKeyParent
	}
	committed = true
	return nil
}

// LoadKey reads only the canonical GenerateKey representation from an
// owner-only regular file. Neither path nor file contents are included in any
// returned error.
func LoadKey(path string) ([]byte, error) {
	clean, err := cleanKeyPath(path)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(clean)
	parentInfo, err := inspectKeyParent(parent)
	if err != nil {
		return nil, err
	}
	initialInfo, err := os.Lstat(clean)
	if err != nil || !validLoadableKeyFile(initialInfo) {
		return nil, errInvalidKeyFile
	}

	file, err := os.Open(clean)
	if err != nil {
		return nil, errReadKeyFile
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	openedInfo, err := file.Stat()
	if err != nil || !validLoadableKeyFile(openedInfo) || !os.SameFile(initialInfo, openedInfo) {
		return nil, errInvalidKeyFile
	}
	if !sameKeyParent(parent, parentInfo) {
		return nil, errUnsafeKeyParent
	}

	contents, err := io.ReadAll(io.LimitReader(file, pseudonymKeyFileBytes+1))
	if err != nil {
		return nil, errReadKeyFile
	}
	defer clear(contents)
	if len(contents) != pseudonymKeyFileBytes || contents[len(contents)-1] != '\n' {
		return nil, errInvalidKeyFile
	}
	for _, character := range contents[:pseudonymKeyBytes*2] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return nil, errInvalidKeyFile
		}
	}
	var decoded [pseudonymKeyBytes]byte
	defer clear(decoded[:])
	if written, err := hex.Decode(decoded[:], contents[:pseudonymKeyBytes*2]); err != nil || written != pseudonymKeyBytes {
		return nil, errInvalidKeyFile
	}

	finalInfo, err := os.Lstat(clean)
	if err != nil || !validLoadableKeyFile(finalInfo) || !os.SameFile(initialInfo, finalInfo) {
		return nil, errInvalidKeyFile
	}
	if !sameKeyParent(parent, parentInfo) {
		return nil, errUnsafeKeyParent
	}
	if err := file.Close(); err != nil {
		closed = true
		return nil, errReadKeyFile
	}
	closed = true

	key := make([]byte, pseudonymKeyBytes)
	copy(key, decoded[:])
	return key, nil
}

func cleanKeyPath(path string) (string, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 || strings.HasSuffix(path, string(os.PathSeparator)) {
		return "", errInvalidKeyPath
	}
	clean := filepath.Clean(path)
	base := filepath.Base(clean)
	if clean == "." || base == "." || base == string(os.PathSeparator) {
		return "", errInvalidKeyPath
	}
	absolute, err := filepath.Abs(clean)
	if err != nil {
		return "", errInvalidKeyPath
	}
	anchor, err := trustedKeyPathAnchor(absolute)
	if err != nil {
		return "", errInvalidKeyPath
	}
	resolvedAnchor, err := filepath.EvalSymlinks(anchor)
	if err != nil {
		return "", errInvalidKeyPath
	}
	relative, err := filepath.Rel(anchor, absolute)
	if err != nil || relativeEscapesParent(relative) {
		return "", errInvalidKeyPath
	}
	return filepath.Join(resolvedAnchor, relative), nil
}

func ensureKeyParent(parent string) (os.FileInfo, error) {
	parent, err := canonicalKeyParent(parent)
	if err != nil {
		return nil, errUnsafeKeyParent
	}
	components, err := keyParentComponents(parent)
	if err != nil {
		return nil, errUnsafeKeyParent
	}
	var final os.FileInfo
	for _, candidate := range components {
		created := false
		info, statErr := os.Lstat(candidate)
		if errors.Is(statErr, os.ErrNotExist) {
			if err := os.Mkdir(candidate, 0o700); err != nil {
				if !errors.Is(err, os.ErrExist) {
					return nil, errCreateKeyParent
				}
			} else {
				created = true
			}
			info, statErr = os.Lstat(candidate)
		} else if statErr != nil {
			return nil, errUnsafeKeyParent
		}
		if statErr != nil || !isRealDirectory(info) {
			if created {
				return nil, errCreateKeyParent
			}
			return nil, errUnsafeKeyParent
		}
		if created {
			directory, err := os.Open(candidate)
			if err != nil {
				return nil, errCreateKeyParent
			}
			openedInfo, statErr := directory.Stat()
			if statErr != nil || !isRealDirectory(openedInfo) || !os.SameFile(info, openedInfo) {
				_ = directory.Close()
				return nil, errUnsafeKeyParent
			}
			if err := directory.Chmod(0o700); err != nil {
				_ = directory.Close()
				return nil, errCreateKeyParent
			}
			if err := directory.Close(); err != nil {
				return nil, errCreateKeyParent
			}
			info, err = os.Lstat(candidate)
			if err != nil || !isRealDirectory(info) || info.Mode().Perm() != 0o700 {
				return nil, errUnsafeKeyParent
			}
		}
		final = info
	}
	if final == nil {
		return nil, errUnsafeKeyParent
	}
	return final, nil
}

func inspectKeyParent(parent string) (os.FileInfo, error) {
	parent, err := canonicalKeyParent(parent)
	if err != nil {
		return nil, errUnsafeKeyParent
	}
	components, err := keyParentComponents(parent)
	if err != nil {
		return nil, errUnsafeKeyParent
	}
	var final os.FileInfo
	for _, candidate := range components {
		info, err := os.Lstat(candidate)
		if err != nil || !isRealDirectory(info) {
			return nil, errUnsafeKeyParent
		}
		final = info
	}
	if final == nil {
		return nil, errUnsafeKeyParent
	}
	return final, nil
}

func canonicalKeyParent(parent string) (string, error) {
	absolute, err := filepath.Abs(filepath.Clean(parent))
	if err != nil {
		return "", errInvalidKeyPath
	}
	anchor, err := trustedKeyPathAnchor(absolute)
	if err != nil {
		return "", errInvalidKeyPath
	}
	resolvedAnchor, err := filepath.EvalSymlinks(anchor)
	if err != nil {
		return "", errInvalidKeyPath
	}
	relative, err := filepath.Rel(anchor, absolute)
	if err != nil || relativeEscapesParent(relative) {
		return "", errInvalidKeyPath
	}
	return filepath.Join(resolvedAnchor, relative), nil
}

func trustedKeyPathAnchor(absolute string) (string, error) {
	root := filepath.VolumeName(absolute) + string(os.PathSeparator)
	candidates := []string{root}
	if workingDirectory, err := os.Getwd(); err == nil {
		candidates = append(candidates, workingDirectory)
	}
	if temporaryDirectory := os.TempDir(); temporaryDirectory != "" {
		candidates = append(candidates, temporaryDirectory)
	}
	anchor := root
	for _, candidate := range candidates {
		candidate, err := filepath.Abs(filepath.Clean(candidate))
		if err != nil || !pathContains(candidate, absolute) {
			continue
		}
		if len(candidate) > len(anchor) {
			anchor = candidate
		}
	}
	if _, err := os.Lstat(anchor); err != nil {
		return "", errInvalidKeyPath
	}
	return anchor, nil
}

func pathContains(parent, target string) bool {
	relative, err := filepath.Rel(parent, target)
	return err == nil && !relativeEscapesParent(relative)
}

func relativeEscapesParent(relative string) bool {
	return filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func keyParentComponents(parent string) ([]string, error) {
	parent = filepath.Clean(parent)
	root := filepath.VolumeName(parent) + string(os.PathSeparator)
	relative, err := filepath.Rel(root, parent)
	if err != nil || relativeEscapesParent(relative) {
		return nil, errUnsafeKeyParent
	}
	components := []string{root}
	if relative == "." {
		return components, nil
	}
	current := root
	for _, component := range strings.Split(relative, string(os.PathSeparator)) {
		if component == "" || component == "." || component == ".." {
			return nil, errUnsafeKeyParent
		}
		current = filepath.Join(current, component)
		components = append(components, current)
	}
	return components, nil
}

func isRealDirectory(info os.FileInfo) bool {
	return info != nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func sameKeyParent(parent string, expected os.FileInfo) bool {
	if expected == nil {
		return false
	}
	current, err := inspectKeyParent(parent)
	return err == nil && os.SameFile(expected, current)
}

func validGeneratedKeyFile(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o600 && info.Size() == pseudonymKeyFileBytes
}

func validLoadableKeyFile(info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() || info.Size() != pseudonymKeyFileBytes {
		return false
	}
	mode := info.Mode()
	permissions := mode.Perm()
	return permissions&0o077 == 0 && permissions&0o400 != 0 && permissions&0o111 == 0 && mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}

func removeSameFile(path string, expected os.FileInfo) {
	if expected == nil {
		return
	}
	current, err := os.Lstat(path)
	if err == nil && os.SameFile(expected, current) {
		_ = os.Remove(path)
	}
}
