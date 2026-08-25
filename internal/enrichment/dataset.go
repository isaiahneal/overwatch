package enrichment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const DefaultMaxDatasetBytes = 32 << 20

type DatasetInfo struct {
	Source    string    `json:"source"`
	SHA256    string    `json:"sha256"`
	Entries   int       `json:"entries"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AtomicCloudDataset parses and validates a complete replacement before a
// single pointer swap. A failed import therefore leaves the last-known-good
// matcher and its provenance untouched.
type AtomicCloudDataset struct {
	mu             sync.RWMutex
	maximumBytes   int
	maximumEntries int
	matcher        *CloudMatcher
	info           DatasetInfo
}

func NewAtomicCloudDataset(maximumBytes, maximumEntries int) (*AtomicCloudDataset, error) {
	if err := validateDatasetLimits(maximumBytes, maximumEntries, DefaultMaxCloudPrefixes); err != nil {
		return nil, err
	}
	matcher, _ := NewCloudMatcher(nil, maximumEntries)
	return &AtomicCloudDataset{maximumBytes: maximumBytes, maximumEntries: maximumEntries, matcher: matcher}, nil
}

func (dataset *AtomicCloudDataset) Import(format CloudFormat, source string, raw []byte, expectedSHA256 string, updatedAt time.Time) (DatasetInfo, error) {
	if dataset == nil {
		return DatasetInfo{}, errors.New("cloud dataset is nil")
	}
	checksum, source, err := validateDatasetImport(raw, dataset.maximumBytes, source, expectedSHA256, updatedAt)
	if err != nil {
		return DatasetInfo{}, err
	}
	entries, err := ParseCloudPrefixes(format, bytes.NewReader(raw), dataset.maximumEntries)
	if err != nil {
		return DatasetInfo{}, err
	}
	if len(entries) == 0 {
		return DatasetInfo{}, errors.New("cloud dataset contains no prefixes")
	}
	matcher, err := NewCloudMatcher(entries, dataset.maximumEntries)
	if err != nil {
		return DatasetInfo{}, err
	}
	info := DatasetInfo{Source: source, SHA256: checksum, Entries: matcher.Len(), UpdatedAt: updatedAt.UTC()}
	dataset.mu.Lock()
	dataset.matcher = matcher
	dataset.info = info
	dataset.mu.Unlock()
	return info, nil
}

func (dataset *AtomicCloudDataset) Match(raw string) (CloudMatch, error) {
	if dataset == nil {
		return CloudMatch{}, errors.New("cloud dataset is nil")
	}
	dataset.mu.RLock()
	matcher := dataset.matcher
	dataset.mu.RUnlock()
	return matcher.Match(raw)
}

func (dataset *AtomicCloudDataset) Info() DatasetInfo {
	if dataset == nil {
		return DatasetInfo{}
	}
	dataset.mu.RLock()
	defer dataset.mu.RUnlock()
	return dataset.info
}

type AtomicOUIDataset struct {
	mu             sync.RWMutex
	maximumBytes   int
	maximumEntries int
	database       *OUIDatabase
	info           DatasetInfo
}

func NewAtomicOUIDataset(maximumBytes, maximumEntries int) (*AtomicOUIDataset, error) {
	if err := validateDatasetLimits(maximumBytes, maximumEntries, DefaultMaxOUIEntries); err != nil {
		return nil, err
	}
	return &AtomicOUIDataset{maximumBytes: maximumBytes, maximumEntries: maximumEntries, database: &OUIDatabase{}}, nil
}

func (dataset *AtomicOUIDataset) ImportCSV(source string, raw []byte, expectedSHA256 string, updatedAt time.Time) (DatasetInfo, error) {
	if dataset == nil {
		return DatasetInfo{}, errors.New("OUI dataset is nil")
	}
	checksum, source, err := validateDatasetImport(raw, dataset.maximumBytes, source, expectedSHA256, updatedAt)
	if err != nil {
		return DatasetInfo{}, err
	}
	database, err := ParseOUI(bytes.NewReader(raw), dataset.maximumEntries)
	if err != nil {
		return DatasetInfo{}, err
	}
	if database.Len() == 0 {
		return DatasetInfo{}, errors.New("OUI dataset contains no assignments")
	}
	info := DatasetInfo{Source: source, SHA256: checksum, Entries: database.Len(), UpdatedAt: updatedAt.UTC()}
	dataset.mu.Lock()
	dataset.database = database
	dataset.info = info
	dataset.mu.Unlock()
	return info, nil
}

func (dataset *AtomicOUIDataset) Lookup(raw string) (OUIMatch, error) {
	if dataset == nil {
		return OUIMatch{}, errors.New("OUI dataset is nil")
	}
	dataset.mu.RLock()
	database := dataset.database
	dataset.mu.RUnlock()
	return database.Lookup(raw)
}

func (dataset *AtomicOUIDataset) Info() DatasetInfo {
	if dataset == nil {
		return DatasetInfo{}
	}
	dataset.mu.RLock()
	defer dataset.mu.RUnlock()
	return dataset.info
}

func validateDatasetLimits(maximumBytes, maximumEntries, absoluteEntries int) error {
	if maximumBytes <= 0 || maximumBytes > DefaultMaxDatasetBytes {
		return fmt.Errorf("dataset byte limit must be between 1 and %d", DefaultMaxDatasetBytes)
	}
	if maximumEntries <= 0 || maximumEntries > absoluteEntries {
		return fmt.Errorf("dataset entry limit must be between 1 and %d", absoluteEntries)
	}
	return nil
}

func validateDatasetImport(raw []byte, maximumBytes int, source, expectedSHA256 string, updatedAt time.Time) (string, string, error) {
	if len(raw) == 0 || len(raw) > maximumBytes {
		return "", "", fmt.Errorf("dataset size must be between 1 and %d bytes", maximumBytes)
	}
	source = strings.TrimSpace(source)
	if source == "" || len(source) > 512 {
		return "", "", errors.New("dataset source must be between 1 and 512 bytes")
	}
	if updatedAt.IsZero() {
		return "", "", errors.New("dataset updated_at is required")
	}
	digest := sha256.Sum256(raw)
	checksum := hex.EncodeToString(digest[:])
	expectedSHA256 = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(expectedSHA256)), "sha256:")))
	if expectedSHA256 != "" {
		if len(expectedSHA256) != 64 || !isLowerHexDigest(expectedSHA256) {
			return "", "", errors.New("expected dataset checksum must be 64 lowercase hex characters")
		}
		if checksum != expectedSHA256 {
			return "", "", errors.New("dataset checksum mismatch")
		}
	}
	return checksum, source, nil
}

func isLowerHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}
