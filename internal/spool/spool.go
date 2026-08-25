package spool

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
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"golang.org/x/sys/unix"
)

var (
	ErrFull           = errors.New("sensor spool is full; newest event rejected")
	ErrRecordTooLarge = errors.New("sensor spool event exceeds the per-record limit")
	ErrQuarantineFull = errors.New("sensor quarantine reached its bounded entry limit")
	ErrEntryLimit     = errors.New("sensor spool directory reached its bounded entry limit")
)

const (
	MinimumBytes                int64 = 1 << 20
	MaximumBytes                int64 = 16 << 30
	MaximumEvents                     = 65_536
	maximumRecordBytes          int64 = 2 << 20
	maximumRootEntries                = MaximumEvents + 1024
	maxAdapterQuarantineEntries       = 1024
	maxAdapterFailureReason           = 1024
	maxAdapterFailureInput            = 255
	eagerReplayReconcileEvents        = 32
)

type Stats struct {
	Events      int   `json:"events"`
	Bytes       int64 `json:"bytes"`
	MaxBytes    int64 `json:"max_bytes"`
	Quarantined int   `json:"quarantined"`
	Overflows   int64 `json:"overflows"`
}

// AdapterFailure carries bounded diagnostic facts about a malformed adapter
// record. Raw is used only to derive a digest and optional event type; it is
// never written to the quarantine artifact.
type AdapterFailure struct {
	Adapter     string
	Input       string
	Line        int
	RecordBytes int
	Digest      string
	Raw         []byte
	Reason      string
	OccurredAt  time.Time
}

type adapterQuarantineRecord struct {
	Kind          string    `json:"kind"`
	Adapter       string    `json:"adapter"`
	Input         string    `json:"input"`
	Line          int       `json:"line"`
	RecordBytes   int       `json:"record_bytes"`
	SHA256        string    `json:"sha256"`
	EventType     string    `json:"event_type,omitempty"`
	Reason        string    `json:"reason"`
	RawRetained   bool      `json:"raw_retained"`
	QuarantinedAt time.Time `json:"quarantined_at"`
}

type spoolQuarantineRecord struct {
	Kind          string    `json:"kind"`
	RecordBytes   int64     `json:"record_bytes"`
	SHA256        string    `json:"sha256"`
	DigestBasis   string    `json:"digest_basis"`
	SchemaVersion int       `json:"schema_version,omitempty"`
	EventIDSet    bool      `json:"event_id_set"`
	Reason        string    `json:"reason"`
	RawRetained   bool      `json:"raw_retained"`
	QuarantinedAt time.Time `json:"quarantined_at"`
}

type Spool struct {
	directory           string
	maxBytes            int64
	openRecord          func(string) (*os.File, os.FileInfo, error)
	syncDirectory       func(string) error
	mu                  sync.Mutex
	bytes               int64
	events              int
	rootEntries         int
	entryBytes          map[string]int64
	orderedEntries      []string
	entryHead           int
	directoryModTime    time.Time
	nextReconcileEvents int
	reconciliations     uint64
	sequence            atomic.Uint64
	overflows           atomic.Int64
}

// Inspect reports spool usage without creating directories or changing corrupt
// files. It is used by read-only diagnostics.
func Inspect(directory string, maxBytes int64) (Stats, error) {
	stats := Stats{MaxBytes: maxBytes}
	clean := filepath.Clean(directory)
	entries, err := readDirectoryBounded(clean, maximumRootEntries)
	if errors.Is(err, os.ErrNotExist) {
		return stats, nil
	}
	if err != nil {
		return stats, fmt.Errorf("read spool: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			if entry.Name() == "quarantine" {
				quarantined, readErr := readDirectoryBounded(filepath.Join(clean, entry.Name()), maxAdapterQuarantineEntries)
				if readErr != nil {
					return stats, fmt.Errorf("read quarantine: %w", readErr)
				}
				stats.Quarantined = len(quarantined)
			}
			continue
		}
		info, infoErr := os.Lstat(filepath.Join(clean, entry.Name()))
		if infoErr != nil {
			return stats, fmt.Errorf("stat spool entry: %w", infoErr)
		}
		if strings.HasSuffix(entry.Name(), ".json") {
			stats.Events++
		}
		if info.Size() < 0 || info.Size() > (1<<63-1)-stats.Bytes {
			return stats, errors.New("spool byte accounting overflow")
		}
		stats.Bytes += info.Size()
	}
	return stats, nil
}

func Open(directory string, maxBytes int64) (*Spool, error) {
	if maxBytes < MinimumBytes || maxBytes > MaximumBytes {
		return nil, fmt.Errorf("spool max size must be between %d and %d bytes", MinimumBytes, MaximumBytes)
	}
	clean := filepath.Clean(directory)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("create spool: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(clean, "quarantine"), 0o700); err != nil {
		return nil, fmt.Errorf("create quarantine: %w", err)
	}
	if err := cleanupPendingDirectory(filepath.Join(clean, "quarantine"), maxAdapterQuarantineEntries+16); err != nil {
		return nil, err
	}
	s := &Spool{directory: clean, maxBytes: maxBytes, openRecord: openSpoolRecord, syncDirectory: syncDirectory, entryBytes: map[string]int64{}, nextReconcileEvents: 1}
	if err := s.refreshBytesLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// Enqueue atomically appends an event. Overflow rejects the newest event rather than
// silently dropping older evidence or exceeding the configured disk budget.
func (s *Spool) Enqueue(event contracts.Event) error {
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode spool event: %w", err)
	}
	data = append(data, '\n')
	if int64(len(data)) > maximumRecordBytes {
		return ErrRecordTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reconcileBeforeEnqueueLocked(); err != nil {
		return err
	}
	recordBytes := int64(len(data))
	if s.events >= MaximumEvents ||
		s.rootEntries >= maximumRootEntries ||
		s.bytes < 0 ||
		s.bytes > s.maxBytes ||
		recordBytes > s.maxBytes-s.bytes {
		s.overflows.Add(1)
		return ErrFull
	}
	sequence := s.sequence.Add(1)
	name := fmt.Sprintf("%020d-%08d-%s.json", time.Now().UTC().UnixNano(), sequence, safeName(event.EventID))
	temporary, err := os.CreateTemp(s.directory, ".pending-*")
	if err != nil {
		return fmt.Errorf("create pending spool event: %w", err)
	}
	temporaryName := temporary.Name()
	committed := false
	s.rootEntries++
	defer func() {
		_ = temporary.Close()
		if !committed {
			if removeErr := os.Remove(temporaryName); removeErr == nil || errors.Is(removeErr, os.ErrNotExist) {
				if s.rootEntries > 0 {
					s.rootEntries--
				}
			} else {
				// Keep the leaked entry conservatively accounted and force the
				// next operation to reconcile its authoritative size and type.
				s.directoryModTime = time.Time{}
			}
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure spool event: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		return fmt.Errorf("write spool event: %w", err)
	}
	if err := temporary.Chmod(0o400); err != nil {
		return fmt.Errorf("seal spool event: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync spool event: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close spool event: %w", err)
	}
	if err := os.Rename(temporaryName, filepath.Join(s.directory, name)); err != nil {
		return fmt.Errorf("commit spool event: %w", err)
	}
	committed = true
	// The final name now exists even if the following directory sync fails.
	// Force the next operation to rebuild the cache before trusting it.
	s.directoryModTime = time.Time{}
	if err := s.syncDirectory(s.directory); err != nil {
		return fmt.Errorf("sync committed spool event: %w", err)
	}
	s.bytes += recordBytes
	s.events++
	s.entryBytes[name] = recordBytes
	s.insertOrderedEntry(name)
	if err := s.updateDirectoryModTimeLocked(); err != nil {
		return err
	}
	return nil
}

// QuarantineAdapter records bounded metadata for a malformed adapter record.
// It deliberately does not retain the raw record, which may contain payload or
// file content outside Overwatch's collection policy.
func (s *Spool) QuarantineAdapter(failure AdapterFailure) error {
	if failure.Adapter != "suricata" && failure.Adapter != "zeek" {
		return errors.New("adapter quarantine source is unsupported")
	}
	if failure.Line < 1 || failure.RecordBytes < 0 {
		return errors.New("adapter quarantine position is invalid")
	}
	if failure.RecordBytes == 0 {
		failure.RecordBytes = len(failure.Raw)
	}
	digest := strings.ToLower(strings.TrimSpace(failure.Digest))
	if digest == "" {
		digestBytes := sha256.Sum256(failure.Raw)
		digest = fmt.Sprintf("%x", digestBytes)
	}
	if len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		return errors.New("adapter quarantine digest is invalid")
	}
	reason := boundedUTF8(strings.TrimSpace(strings.ToValidUTF8(failure.Reason, "")), maxAdapterFailureReason)
	if reason == "" {
		return errors.New("adapter quarantine reason is required")
	}
	input := boundedUTF8(filepath.Base(strings.TrimSpace(strings.ToValidUTF8(failure.Input, ""))), maxAdapterFailureInput)
	if input == "." || input == string(filepath.Separator) {
		input = "adapter-input"
	}
	occurredAt := failure.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	eventType := adapterEventType(failure.Raw)
	record := adapterQuarantineRecord{
		Kind:          "adapter-record-error",
		Adapter:       failure.Adapter,
		Input:         input,
		Line:          failure.Line,
		RecordBytes:   failure.RecordBytes,
		SHA256:        digest,
		EventType:     eventType,
		Reason:        reason,
		RawRetained:   false,
		QuarantinedAt: occurredAt,
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode adapter quarantine record: %w", err)
	}
	data = append(data, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	quarantineDirectory := filepath.Join(s.directory, "quarantine")
	entries, err := readDirectoryBounded(quarantineDirectory, maxAdapterQuarantineEntries)
	if err != nil {
		if errors.Is(err, ErrEntryLimit) {
			return ErrQuarantineFull
		}
		return fmt.Errorf("read quarantine: %w", err)
	}
	if len(entries) >= maxAdapterQuarantineEntries {
		return ErrQuarantineFull
	}
	sequence := s.sequence.Add(1)
	name := fmt.Sprintf("%020d-%08d-%s-%s.adapter-error.json", occurredAt.UnixNano(), sequence, failure.Adapter, digest[:16])
	temporary, err := os.CreateTemp(quarantineDirectory, ".pending-adapter-*")
	if err != nil {
		return fmt.Errorf("create adapter quarantine record: %w", err)
	}
	temporaryName := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryName)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure adapter quarantine record: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		return fmt.Errorf("write adapter quarantine record: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync adapter quarantine record: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close adapter quarantine record: %w", err)
	}
	if err := os.Rename(temporaryName, filepath.Join(quarantineDirectory, name)); err != nil {
		return fmt.Errorf("commit adapter quarantine record: %w", err)
	}
	if err := s.syncDirectory(quarantineDirectory); err != nil {
		return fmt.Errorf("sync adapter quarantine record: %w", err)
	}
	committed = true
	return nil
}

// Replay processes every currently queued event oldest-first. A successful send
// deletes the durable item. A transient send failure stops replay so ordering is
// preserved. Corrupt items are quarantined and replay continues.
func (s *Spool) Replay(ctx context.Context, send func(context.Context, contracts.Event) error) (int, error) {
	return s.ReplayLimit(ctx, 0, send)
}

// ReplayLimit processes at most maxEvents valid events oldest-first. A limit of
// zero drains the current backlog. The bounded form lets a live sensor make
// progress on an outage backlog without monopolizing its delivery worker.
func (s *Spool) ReplayLimit(ctx context.Context, maxEvents int, send func(context.Context, contracts.Event) error) (replayed int, resultErr error) {
	if maxEvents < 0 {
		return 0, errors.New("spool replay limit must not be negative")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reconcileDirectoryChangesLocked(); err != nil {
		return 0, err
	}
	defer func() {
		if resultErr != nil {
			return
		}
		if err := s.updateDirectoryModTimeLocked(); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	activeNames := s.activeEntryNames()
	if maxEvents > 0 && len(activeNames) > maxEvents {
		activeNames = activeNames[:maxEvents]
	}
	names := append([]string(nil), activeNames...)
	processed := 0
	for _, name := range names {
		if maxEvents > 0 && processed >= maxEvents {
			break
		}
		if err := ctx.Err(); err != nil {
			return replayed, err
		}
		processed++
		path := filepath.Join(s.directory, name)
		entryInfo, err := os.Lstat(path)
		if err != nil {
			return replayed, fmt.Errorf("stat spool event: %w", err)
		}
		if entryInfo.Size() < 0 {
			return replayed, errors.New("spool event reported a negative size")
		}
		if err := s.updateAccountedEntry(name, entryInfo.Size()); err != nil {
			return replayed, err
		}
		if entryInfo.Mode()&os.ModeSymlink != 0 || !entryInfo.Mode().IsRegular() {
			if err := s.quarantineSpoolRecordMetadata(path, name, entryInfo.Size(), entryInfo, "spool record is not a regular no-follow file"); err != nil {
				return replayed, err
			}
			continue
		}
		file, openedInfo, err := s.openRecord(path)
		if err != nil {
			currentInfo, statErr := os.Lstat(path)
			if statErr != nil {
				return replayed, fmt.Errorf("inspect unsafe spool event after open failure: %w", errors.Join(err, statErr))
			}
			if currentInfo.Mode()&os.ModeSymlink == 0 && currentInfo.Mode().IsRegular() {
				return replayed, fmt.Errorf("open regular spool event: %w", err)
			}
			if err := s.quarantineSpoolRecordMetadata(path, name, currentInfo.Size(), currentInfo, "spool record could not be opened as a regular no-follow file"); err != nil {
				return replayed, err
			}
			continue
		}
		if openedInfo.Size() > maximumRecordBytes {
			quarantineErr := s.quarantineSpoolRecordMetadata(path, name, openedInfo.Size(), openedInfo, fmt.Sprintf("spool record exceeds the bounded %d-byte replay limit", maximumRecordBytes))
			if err := closeReplayRecord(file, quarantineErr); err != nil {
				return replayed, err
			}
			continue
		}
		limited := &io.LimitedReader{R: file, N: maximumRecordBytes + 1}
		data, readErr := io.ReadAll(limited)
		if readErr != nil {
			return replayed, closeReplayRecord(file, fmt.Errorf("read spool event: %w", readErr))
		}
		if int64(len(data)) > maximumRecordBytes {
			recordBytes := openedInfo.Size()
			if int64(len(data)) > recordBytes {
				recordBytes = int64(len(data))
			}
			quarantineErr := s.quarantineSpoolRecordMetadata(path, name, recordBytes, openedInfo, fmt.Sprintf("spool record exceeds the bounded %d-byte replay limit", maximumRecordBytes))
			if err := closeReplayRecord(file, quarantineErr); err != nil {
				return replayed, err
			}
			continue
		}
		var event contracts.Event
		decoderErr := json.Unmarshal(data, &event)
		validationErr := decoderErr
		if decoderErr == nil {
			validationErr = events.Validate(event, time.Now().UTC())
		}
		if validationErr != nil {
			reason := errors.New("event schema or privacy validation failed")
			if decoderErr != nil {
				reason = errors.New("event JSON decoding failed")
			}
			quarantineErr := s.quarantineInvalidSpoolRecord(path, data, event, reason, openedInfo)
			if err := closeReplayRecord(file, quarantineErr); err != nil {
				return replayed, err
			}
			continue
		}
		if err := send(ctx, event); err != nil {
			return replayed, closeReplayRecord(file, err)
		}
		removeErr := s.removeSpoolRecord(path, openedInfo)
		if removeErr != nil {
			removeErr = fmt.Errorf("remove replayed event: %w", removeErr)
		}
		if err := closeReplayRecord(file, removeErr); err != nil {
			return replayed, err
		}
		s.removeAccountedEntry(name)
		replayed++
	}
	return replayed, nil
}

// closeReplayRecord releases the descriptor only after the path operation has
// completed. Keeping the descriptor open pins the verified inode on platforms
// that can otherwise immediately reuse it after a concurrent path replacement.
func closeReplayRecord(file *os.File, operationErr error) error {
	if closeErr := file.Close(); closeErr != nil {
		return errors.Join(operationErr, fmt.Errorf("close spool event: %w", closeErr))
	}
	return operationErr
}

// quarantineInvalidSpoolRecord replaces an invalid durable event with bounded
// diagnostic metadata. The raw record is deleted rather than moved because a
// corrupt or manually modified spool entry may contain data outside policy.
// Replay continues so one permanently invalid item cannot poison later events.
func (s *Spool) quarantineInvalidSpoolRecord(path string, data []byte, event contracts.Event, validationErr error, expected os.FileInfo) error {
	digestBytes := sha256.Sum256(data)
	digest := fmt.Sprintf("%x", digestBytes)
	reason := boundedUTF8(strings.TrimSpace(strings.ToValidUTF8(validationErr.Error(), "")), maxAdapterFailureReason)
	record := spoolQuarantineRecord{
		Kind:          "spool-event-error",
		RecordBytes:   int64(len(data)),
		SHA256:        digest,
		DigestBasis:   "record-content",
		SchemaVersion: event.SchemaVersion,
		EventIDSet:    event.EventID != "",
		Reason:        reason,
		RawRetained:   false,
		QuarantinedAt: time.Now().UTC(),
	}
	return s.commitSpoolQuarantineRecord(path, expected, record)
}

func (s *Spool) quarantineSpoolRecordMetadata(path, name string, recordBytes int64, expected os.FileInfo, reason string) error {
	if recordBytes < 0 {
		recordBytes = 0
	}
	digestBytes := sha256.Sum256([]byte(fmt.Sprintf("unsafe-spool-record:%s:%d", name, recordBytes)))
	record := spoolQuarantineRecord{
		Kind:          "spool-event-error",
		RecordBytes:   recordBytes,
		SHA256:        fmt.Sprintf("%x", digestBytes),
		DigestBasis:   "record-name-and-size",
		Reason:        boundedUTF8(reason, maxAdapterFailureReason),
		RawRetained:   false,
		QuarantinedAt: time.Now().UTC(),
	}
	return s.commitSpoolQuarantineRecord(path, expected, record)
}

func (s *Spool) commitSpoolQuarantineRecord(path string, expected os.FileInfo, record spoolQuarantineRecord) error {
	digest := record.SHA256
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode invalid spool diagnostic: %w", err)
	}
	encoded = append(encoded, '\n')
	quarantineDirectory := filepath.Join(s.directory, "quarantine")
	name := digest[:16] + ".spool-error.json"
	target := filepath.Join(quarantineDirectory, name)
	// #nosec G703 -- name is derived only from an in-process SHA-256 digest and
	// a fixed suffix; it cannot contain separators or caller-controlled path data.
	if _, statErr := os.Stat(target); errors.Is(statErr, os.ErrNotExist) {
		entries, readErr := readDirectoryBounded(quarantineDirectory, maxAdapterQuarantineEntries)
		if readErr != nil {
			if errors.Is(readErr, ErrEntryLimit) {
				return ErrQuarantineFull
			}
			return fmt.Errorf("read spool quarantine: %w", readErr)
		}
		if len(entries) >= maxAdapterQuarantineEntries {
			return ErrQuarantineFull
		}
	} else if statErr != nil {
		return fmt.Errorf("inspect invalid spool diagnostic: %w", statErr)
	}
	temporary, err := os.CreateTemp(quarantineDirectory, ".pending-spool-error-*")
	if err != nil {
		return fmt.Errorf("create invalid spool diagnostic: %w", err)
	}
	temporaryName := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryName)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure invalid spool diagnostic: %w", err)
	}
	if _, err := temporary.Write(encoded); err != nil {
		return fmt.Errorf("write invalid spool diagnostic: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync invalid spool diagnostic: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close invalid spool diagnostic: %w", err)
	}
	// #nosec G703 -- target uses the fixed quarantine directory plus the
	// internally computed hexadecimal digest name validated above.
	if err := os.Rename(temporaryName, target); err != nil {
		return fmt.Errorf("commit invalid spool diagnostic: %w", err)
	}
	if err := s.syncDirectory(quarantineDirectory); err != nil {
		return fmt.Errorf("sync invalid spool diagnostic: %w", err)
	}
	committed = true
	if err := s.removeSpoolRecord(path, expected); err != nil {
		return fmt.Errorf("remove invalid spool event after diagnostic commit: %w", err)
	}
	s.removeAccountedEntry(filepath.Base(path))
	return nil
}

// openSpoolRecord opens exactly the final path without following symlinks, then
// verifies that the descriptor and path still identify the same regular file.
// O_NONBLOCK prevents a malicious replacement with a FIFO from stalling replay.
func openSpoolRecord(path string) (*os.File, os.FileInfo, error) {
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(descriptor), path)
	if file == nil {
		_ = unix.Close(descriptor)
		return nil, nil, errors.New("create spool file handle")
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	pathInfo, err := os.Lstat(path)
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() || !os.SameFile(info, pathInfo) {
		_ = file.Close()
		return nil, nil, errors.New("spool path is not the opened regular file")
	}
	return file, info, nil
}

func (s *Spool) removeSpoolRecord(path string, expected os.FileInfo) error {
	detached, err := detachedSpoolPath(filepath.Dir(path))
	if err != nil {
		return err
	}
	// Regular replay callers must keep the descriptor that produced expected
	// open until this returns. SameFile's device/inode identity is ABA-safe only
	// while that original inode remains pinned.
	// Rename first so a replacement that wins the race is preserved under a
	// replayable .json name rather than unlinked. A crash after the rename also
	// leaves the original record discoverable on the next startup.
	if err := os.Rename(path, detached); err != nil {
		return err
	}
	// Renaming changes the authoritative queue even when a later identity check
	// returns an error. Force the next operation to rebuild the cache instead of
	// relying on directory timestamp granularity to notice the detached name.
	s.directoryModTime = time.Time{}
	current, err := os.Lstat(detached)
	if err != nil {
		return fmt.Errorf("inspect detached spool record: %w", err)
	}
	if expected != nil && !os.SameFile(expected, current) {
		return fmt.Errorf("spool path changed during replay; replacement preserved as %s", filepath.Base(detached))
	}
	if err := os.Remove(detached); err != nil {
		return err
	}
	return s.syncDirectory(filepath.Dir(path))
}

func syncDirectory(directory string) error {
	handle, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open directory for sync: %w", err)
	}
	defer handle.Close()
	if err := handle.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}

func detachedSpoolPath(directory string) (string, error) {
	for attempt := 0; attempt < 4; attempt++ {
		random := make([]byte, 16)
		if _, err := rand.Read(random); err != nil {
			return "", fmt.Errorf("create detached spool identity: %w", err)
		}
		candidate := filepath.Join(directory, ".removing-"+hex.EncodeToString(random)+".json")
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", fmt.Errorf("inspect detached spool path: %w", err)
		}
	}
	return "", errors.New("could not allocate a unique detached spool path")
}

func (s *Spool) refreshBytesLocked() error {
	return s.refreshBytesWithLstatLocked(os.Lstat)
}

func (s *Spool) refreshBytesWithLstatLocked(lstat func(string) (os.FileInfo, error)) error {
	entries, err := readDirectoryBounded(s.directory, maximumRootEntries)
	if err != nil {
		return err
	}
	var total int64
	rootEntries := len(entries)
	entryBytes := make(map[string]int64, min(len(entries), MaximumEvents))
	ordered := make([]string, 0, min(len(entries), MaximumEvents))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(s.directory, entry.Name())
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove interrupted pending spool write: %w", err)
			}
			rootEntries--
			continue
		}
		info, err := lstat(path)
		if err != nil {
			return fmt.Errorf("stat spool entry: %w", err)
		}
		if info.Size() < 0 || info.Size() > (1<<63-1)-total {
			return errors.New("spool byte accounting overflow")
		}
		total += info.Size()
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if len(ordered) >= MaximumEvents {
			return ErrEntryLimit
		}
		entryBytes[entry.Name()] = info.Size()
		ordered = append(ordered, entry.Name())
	}
	sort.Strings(ordered)
	s.bytes = total
	s.events = len(ordered)
	s.rootEntries = rootEntries
	s.entryBytes = entryBytes
	s.orderedEntries = ordered
	s.entryHead = 0
	s.nextReconcileEvents = nextPowerOfTwo(max(1, s.events+1))
	s.reconciliations++
	return s.updateDirectoryModTimeLocked()
}

func (s *Spool) Stats() (Stats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshBytesLocked(); err != nil {
		return Stats{}, err
	}
	quarantine, err := readDirectoryBounded(filepath.Join(s.directory, "quarantine"), maxAdapterQuarantineEntries)
	if err != nil {
		return Stats{}, fmt.Errorf("read quarantine: %w", err)
	}
	return Stats{Events: s.events, Bytes: s.bytes, MaxBytes: s.maxBytes, Quarantined: len(quarantine), Overflows: s.overflows.Load()}, nil
}

func (s *Spool) entries() ([]os.DirEntry, error) {
	entries, err := readDirectoryBounded(s.directory, maximumRootEntries)
	if err != nil {
		return nil, fmt.Errorf("read spool: %w", err)
	}
	entries = slicesDeleteFunc(entries, func(entry os.DirEntry) bool { return entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") })
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

func (s *Spool) reconcileBeforeEnqueueLocked() error {
	info, err := os.Stat(s.directory)
	if err != nil {
		return fmt.Errorf("inspect spool directory: %w", err)
	}
	directoryChanged := s.directoryModTime.IsZero() || !info.ModTime().Equal(s.directoryModTime)
	if directoryChanged || s.events >= s.nextReconcileEvents {
		return s.refreshBytesLocked()
	}
	return nil
}

func (s *Spool) reconcileDirectoryChangesLocked() error {
	// Some filesystems can create or rename an entry within the same timestamp
	// quantum as the cached directory metadata. Small queues are cheap to verify
	// authoritatively and are the common live-delivery case. Larger outage
	// backlogs keep the timestamp-gated path so bounded replay remains amortized.
	if s.events <= eagerReplayReconcileEvents && s.rootEntries <= eagerReplayReconcileEvents+1 {
		return s.refreshBytesLocked()
	}
	info, err := os.Stat(s.directory)
	if err != nil {
		return fmt.Errorf("inspect spool directory: %w", err)
	}
	if s.directoryModTime.IsZero() || !info.ModTime().Equal(s.directoryModTime) {
		return s.refreshBytesLocked()
	}
	return nil
}

func (s *Spool) updateDirectoryModTimeLocked() error {
	info, err := os.Stat(s.directory)
	if err != nil {
		return fmt.Errorf("inspect spool directory: %w", err)
	}
	s.directoryModTime = info.ModTime()
	return nil
}

func (s *Spool) activeEntryNames() []string {
	if s.entryHead >= len(s.orderedEntries) {
		return nil
	}
	return s.orderedEntries[s.entryHead:]
}

func (s *Spool) insertOrderedEntry(name string) {
	active := s.activeEntryNames()
	if len(active) == 0 || active[len(active)-1] < name {
		s.orderedEntries = append(s.orderedEntries, name)
		return
	}
	position := sort.SearchStrings(active, name)
	absolute := s.entryHead + position
	s.orderedEntries = append(s.orderedEntries, "")
	copy(s.orderedEntries[absolute+1:], s.orderedEntries[absolute:])
	s.orderedEntries[absolute] = name
}

func (s *Spool) removeAccountedEntry(name string) {
	if size, ok := s.entryBytes[name]; ok {
		if size >= s.bytes {
			s.bytes = 0
		} else {
			s.bytes -= size
		}
		delete(s.entryBytes, name)
	}
	if s.events > 0 {
		s.events--
	}
	if s.rootEntries > 0 {
		s.rootEntries--
	}
	active := s.activeEntryNames()
	if len(active) > 0 && active[0] == name {
		s.entryHead++
		if s.entryHead >= 4096 && s.entryHead*2 >= len(s.orderedEntries) {
			s.orderedEntries = append([]string(nil), s.activeEntryNames()...)
			s.entryHead = 0
		}
		return
	}
	position := sort.SearchStrings(active, name)
	if position < len(active) && active[position] == name {
		absolute := s.entryHead + position
		copy(s.orderedEntries[absolute:], s.orderedEntries[absolute+1:])
		s.orderedEntries = s.orderedEntries[:len(s.orderedEntries)-1]
	}
}

func (s *Spool) updateAccountedEntry(name string, currentSize int64) error {
	previous, ok := s.entryBytes[name]
	if !ok || previous == currentSize {
		s.entryBytes[name] = currentSize
		return nil
	}
	if currentSize > previous {
		growth := currentSize - previous
		if growth > (1<<63-1)-s.bytes {
			return errors.New("spool byte accounting overflow")
		}
		s.bytes += growth
	} else {
		shrink := previous - currentSize
		if shrink >= s.bytes {
			s.bytes = 0
		} else {
			s.bytes -= shrink
		}
	}
	s.entryBytes[name] = currentSize
	return nil
}

func nextPowerOfTwo(value int) int {
	result := 1
	for result < value && result < MaximumEvents {
		result <<= 1
	}
	return result
}

func readDirectoryBounded(directory string, maximum int) ([]os.DirEntry, error) {
	if maximum < 0 {
		return nil, errors.New("directory entry limit must not be negative")
	}
	handle, err := os.Open(directory)
	if err != nil {
		return nil, fmt.Errorf("open directory: %w", err)
	}
	defer handle.Close()
	entries, readErr := handle.ReadDir(maximum + 1)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, fmt.Errorf("read directory: %w", readErr)
	}
	if len(entries) > maximum {
		return nil, ErrEntryLimit
	}
	return entries, nil
}

func cleanupPendingDirectory(directory string, maximum int) error {
	entries, err := readDirectoryBounded(directory, maximum)
	if err != nil {
		return fmt.Errorf("inspect pending directory entries: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), ".pending-") {
			continue
		}
		if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove interrupted pending file: %w", err)
		}
	}
	return nil
}

func safeName(value string) string {
	var builder strings.Builder
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-' || char == '_' {
			builder.WriteRune(char)
		}
	}
	if builder.Len() == 0 {
		return "event"
	}
	return builder.String()
}

func adapterEventType(raw []byte) string {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return ""
	}
	var header struct {
		EventType string `json:"event_type"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return ""
	}
	return boundedUTF8(strings.ToLower(strings.TrimSpace(strings.ToValidUTF8(header.EventType, ""))), 64)
}

func boundedUTF8(value string, maximum int) string {
	if len(value) <= maximum {
		return value
	}
	value = value[:maximum]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func slicesDeleteFunc[S ~[]E, E any](slice S, remove func(E) bool) S {
	result := slice[:0]
	for _, value := range slice {
		if !remove(value) {
			result = append(result, value)
		}
	}
	return result
}
