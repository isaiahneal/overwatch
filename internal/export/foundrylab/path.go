package foundrylab

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// PathWithinDirectory reports whether path is the same filesystem object as
// directory or is beneath it. In addition to lexical containment, it compares
// existing ancestors by filesystem identity so case-insensitive aliases and
// symlinked parent directories cannot bypass destructive-output guards.
func PathWithinDirectory(path, directory string) (bool, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(directory) == "" ||
		strings.IndexByte(path, 0) >= 0 || strings.IndexByte(directory, 0) >= 0 {
		return false, errors.New("path containment inputs are invalid")
	}
	pathAbsolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return false, errors.New("resolve containment path")
	}
	directoryAbsolute, err := filepath.Abs(filepath.Clean(directory))
	if err != nil {
		return false, errors.New("resolve containment directory")
	}
	relative, err := filepath.Rel(directoryAbsolute, pathAbsolute)
	if err != nil {
		return false, errors.New("compare containment paths")
	}
	lexicallyContained := !relativeEscapesParent(relative)

	directoryInfo, err := os.Lstat(directoryAbsolute)
	if errors.Is(err, os.ErrNotExist) {
		return lexicallyContained, nil
	}
	if err != nil {
		return false, errors.New("inspect containment directory")
	}
	if !isRealDirectory(directoryInfo) {
		return false, errors.New("containment directory must be a real directory")
	}
	if lexicallyContained {
		return true, nil
	}

	for candidate := pathAbsolute; ; candidate = filepath.Dir(candidate) {
		candidateInfo, statErr := os.Stat(candidate)
		if statErr == nil {
			if os.SameFile(candidateInfo, directoryInfo) {
				return true, nil
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return false, errors.New("inspect containment path")
		}
		parent := filepath.Dir(candidate)
		if parent == candidate {
			break
		}
	}
	return false, nil
}
