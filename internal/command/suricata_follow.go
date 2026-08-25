package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const (
	defaultAdapterFollowPollInterval = 250 * time.Millisecond
	adapterFollowReadBufferBytes     = 64 << 10
	adapterFollowPrefixBytes         = 4 << 10
	adapterFollowCheckpointMaxBytes  = 16 << 10
	adapterFollowDirectoryMaxEntries = 256
	adapterFollowRotationDrainPolls  = 4
)

type adapterFollowOptions struct {
	Path             string
	Adapter          string
	StateDirectory   string
	CheckpointKey    string
	PollInterval     time.Duration
	MaximumRecord    int
	Parse            func([]byte) (contracts.Event, error)
	Emit             func(contracts.Event) error
	Quarantine       func(spool.AdapterFailure) error
	RotationEOFCount int
}

type adapterFollowCheckpoint struct {
	Version      int    `json:"version"`
	Source       string `json:"source"`
	Identity     string `json:"identity"`
	Offset       int64  `json:"offset"`
	Line         int    `json:"line"`
	PrefixBytes  int    `json:"prefix_bytes"`
	PrefixSHA256 string `json:"prefix_sha256,omitempty"`
}

type adapterFollowPrefix struct {
	Bytes  int
	Digest string
}

type adapterRecordBuilder struct {
	data      []byte
	bytes     int
	oversized bool
	hasher    hash.Hash
}

type followedAdapterFile struct {
	file            *os.File
	identity        string
	offset          int64
	committedOffset int64
	line            int
	prefix          adapterFollowPrefix
	record          adapterRecordBuilder
	rotationEOFs    int
}

func followAdapter(ctx context.Context, options adapterFollowOptions) (adapterReplayStats, error) {
	stats := adapterReplayStats{Diagnostics: []string{}}
	if ctx == nil {
		return stats, errors.New("adapter follower context is required")
	}
	if options.Adapter == "" || options.Path == "" || options.StateDirectory == "" || options.Parse == nil || options.Emit == nil {
		return stats, errors.New("adapter follower requires adapter, path, state directory, parser, and emitter")
	}
	if options.PollInterval <= 0 {
		options.PollInterval = defaultAdapterFollowPollInterval
	}
	if options.MaximumRecord <= 0 {
		options.MaximumRecord = maxAdapterReplayRecordBytes
	}
	if options.RotationEOFCount <= 0 {
		options.RotationEOFCount = adapterFollowRotationDrainPolls
	}

	source, err := filepath.Abs(options.Path)
	if err != nil {
		return stats, fmt.Errorf("resolve adapter follow path: %w", err)
	}
	source = filepath.Clean(source)
	statePath, err := adapterFollowStatePath(options.StateDirectory, options.CheckpointKey, source)
	if err != nil {
		return stats, err
	}
	checkpoint, err := loadAdapterFollowCheckpoint(statePath, source)
	if err != nil {
		return stats, err
	}

	var current *followedAdapterFile
	defer func() {
		if current != nil {
			_ = current.file.Close()
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		if current == nil {
			current, err = openFollowedAdapterFile(source, checkpoint)
			if errors.Is(err, os.ErrNotExist) {
				if err := waitAdapterFollowPoll(ctx, options.PollInterval); err != nil {
					return stats, err
				}
				continue
			}
			if err != nil {
				return stats, err
			}
			checkpoint = current.checkpoint(source)
			if err := saveAdapterFollowCheckpoint(statePath, checkpoint); err != nil {
				return stats, err
			}
		}

		progressed, err := current.readAvailable(ctx, source, statePath, options, &stats)
		if err != nil {
			return stats, err
		}
		if progressed {
			checkpoint = current.checkpoint(source)
			continue
		}

		currentInfo, err := current.file.Stat()
		if err != nil {
			return stats, fmt.Errorf("stat followed adapter input: %w", err)
		}
		prefixMatches, err := adapterFollowPrefixMatches(current.file, currentInfo, current.prefix)
		if err != nil {
			return stats, err
		}
		if currentInfo.Size() < current.offset || !prefixMatches {
			if err := current.reset(source, statePath); err != nil {
				return stats, fmt.Errorf("reset truncated adapter input: %w", err)
			}
			checkpoint = current.checkpoint(source)
			continue
		}

		pathInfo, pathErr := os.Stat(source)
		switch {
		case pathErr == nil && os.SameFile(currentInfo, pathInfo):
			current.rotationEOFs = 0
		case pathErr == nil:
			current.rotationEOFs++
			if current.rotationEOFs >= options.RotationEOFCount {
				if err := current.finishRotatedPartial(source, statePath, options, &stats); err != nil {
					return stats, err
				}
				if err := current.file.Close(); err != nil {
					return stats, fmt.Errorf("close rotated adapter input: %w", err)
				}
				current = nil
				checkpoint = adapterFollowCheckpoint{}
				continue
			}
		case errors.Is(pathErr, os.ErrNotExist):
			current.rotationEOFs = 0
		default:
			return stats, fmt.Errorf("stat adapter follow path: %w", pathErr)
		}

		if err := waitAdapterFollowPoll(ctx, options.PollInterval); err != nil {
			return stats, err
		}
	}
}

func (current *followedAdapterFile) readAvailable(ctx context.Context, source, statePath string, options adapterFollowOptions, stats *adapterReplayStats) (bool, error) {
	buffer := make([]byte, adapterFollowReadBufferBytes)
	startOffset := current.offset
	count, readErr := current.file.Read(buffer)
	if count == 0 {
		if readErr == nil || errors.Is(readErr, io.EOF) {
			return false, nil
		}
		return false, fmt.Errorf("read followed adapter input: %w", readErr)
	}
	// A renamed file can receive late writes while Suricata finishes reopening
	// its output. Only consecutive EOF polls prove that the old inode is drained;
	// any progress restarts that confirmation window.
	current.rotationEOFs = 0
	current.offset += int64(count)
	if err := current.ensurePrefix(); err != nil {
		return false, err
	}

	checkpointChanged := false
	recordStart := 0
	for index, value := range buffer[:count] {
		if value != '\n' {
			continue
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		current.record.append(buffer[recordStart:index], options.MaximumRecord)
		current.line++
		record := current.record.finish()
		quarantineFailures := stats.QuarantineFailures
		if err := processAdapterRecord(source, options.Adapter, current.line, record, options.Parse, options.Emit, options.Quarantine, stats); err != nil {
			return false, err
		}
		if stats.QuarantineFailures > quarantineFailures {
			return false, errors.New("adapter quarantine failed; follower checkpoint was not advanced")
		}
		current.record.reset()
		current.committedOffset = startOffset + int64(index) + 1
		checkpointChanged = true
		recordStart = index + 1
	}
	current.record.append(buffer[recordStart:count], options.MaximumRecord)
	if checkpointChanged {
		if err := saveAdapterFollowCheckpoint(statePath, current.checkpoint(source)); err != nil {
			return false, err
		}
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return false, fmt.Errorf("read followed adapter input: %w", readErr)
	}
	return true, nil
}

func (current *followedAdapterFile) finishRotatedPartial(source, statePath string, options adapterFollowOptions, stats *adapterReplayStats) error {
	if current.record.bytes == 0 {
		return nil
	}
	current.line++
	record := current.record.finish()
	if record.Oversized {
		stats.Oversized++
	}
	diagnostic := boundedAdapterDiagnostic(fmt.Sprintf("%s adapter line %d: unterminated record at rotated file end", options.Adapter, current.line))
	quarantineFailures := stats.QuarantineFailures
	quarantineAdapterRecordFailure(source, options.Adapter, current.line, record, diagnostic, options.Quarantine, stats)
	if stats.QuarantineFailures > quarantineFailures {
		return errors.New("adapter quarantine failed; follower checkpoint was not advanced")
	}
	current.record.reset()
	current.committedOffset = current.offset
	return saveAdapterFollowCheckpoint(statePath, current.checkpoint(source))
}

func (current *followedAdapterFile) ensurePrefix() error {
	if current.prefix.Bytes > 0 {
		return nil
	}
	info, err := current.file.Stat()
	if err != nil {
		return fmt.Errorf("stat adapter input prefix: %w", err)
	}
	prefix, err := readAdapterFollowPrefix(current.file, info, 0)
	if err != nil {
		return err
	}
	current.prefix = prefix
	return nil
}

func (current *followedAdapterFile) reset(source, statePath string) error {
	if _, err := current.file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek truncated adapter input: %w", err)
	}
	current.offset = 0
	current.committedOffset = 0
	current.line = 0
	current.record.reset()
	current.rotationEOFs = 0
	info, err := current.file.Stat()
	if err != nil {
		return fmt.Errorf("stat truncated adapter input: %w", err)
	}
	current.prefix, err = readAdapterFollowPrefix(current.file, info, 0)
	if err != nil {
		return err
	}
	return saveAdapterFollowCheckpoint(statePath, current.checkpoint(source))
}

func (current *followedAdapterFile) checkpoint(source string) adapterFollowCheckpoint {
	return adapterFollowCheckpoint{
		Version:      1,
		Source:       source,
		Identity:     current.identity,
		Offset:       current.committedOffset,
		Line:         current.line,
		PrefixBytes:  current.prefix.Bytes,
		PrefixSHA256: current.prefix.Digest,
	}
}

func (record *adapterRecordBuilder) append(fragment []byte, maximum int) {
	if record.hasher == nil {
		record.hasher = sha256.New()
	}
	if len(fragment) == 0 {
		return
	}
	_, _ = record.hasher.Write(fragment)
	if record.bytes <= int(^uint(0)>>1)-len(fragment) {
		record.bytes += len(fragment)
	} else {
		record.bytes = int(^uint(0) >> 1)
	}
	remaining := maximum - len(record.data)
	if remaining > 0 {
		record.data = append(record.data, fragment[:min(remaining, len(fragment))]...)
	}
	if record.bytes > maximum {
		record.oversized = true
	}
}

func (record *adapterRecordBuilder) finish() adapterRecord {
	if record.hasher == nil {
		record.hasher = sha256.New()
	}
	return adapterRecord{Data: append([]byte(nil), record.data...), Bytes: record.bytes, Digest: hex.EncodeToString(record.hasher.Sum(nil)), Oversized: record.oversized}
}

func (record *adapterRecordBuilder) reset() {
	record.data = record.data[:0]
	record.bytes = 0
	record.oversized = false
	record.hasher = sha256.New()
}

func openFollowedAdapterFile(source string, checkpoint adapterFollowCheckpoint) (*followedAdapterFile, error) {
	stable, stableInfo, stableErr := openRegularAdapterFile(source)
	if stableErr != nil && !errors.Is(stableErr, os.ErrNotExist) {
		return nil, stableErr
	}
	if checkpoint.Identity != "" {
		if stableErr == nil && adapterFileIdentity(stableInfo) == checkpoint.Identity {
			return resumeFollowedAdapterFile(stable, stableInfo, checkpoint)
		}
		recovered, recoveredInfo, err := findAdapterFileIdentity(filepath.Dir(source), checkpoint.Identity)
		if err != nil {
			if stable != nil {
				_ = stable.Close()
			}
			return nil, err
		}
		if recovered != nil {
			if stable != nil {
				_ = stable.Close()
			}
			return resumeFollowedAdapterFile(recovered, recoveredInfo, checkpoint)
		}
	}
	if stableErr != nil {
		return nil, stableErr
	}
	return newFollowedAdapterFile(stable, stableInfo)
}

func newFollowedAdapterFile(file *os.File, info os.FileInfo) (*followedAdapterFile, error) {
	prefix, err := readAdapterFollowPrefix(file, info, 0)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return &followedAdapterFile{file: file, identity: adapterFileIdentity(info), prefix: prefix, record: adapterRecordBuilder{hasher: sha256.New()}}, nil
}

func resumeFollowedAdapterFile(file *os.File, info os.FileInfo, checkpoint adapterFollowCheckpoint) (*followedAdapterFile, error) {
	prefix := adapterFollowPrefix{Bytes: checkpoint.PrefixBytes, Digest: checkpoint.PrefixSHA256}
	matches, err := adapterFollowPrefixMatches(file, info, prefix)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if checkpoint.Offset < 0 || checkpoint.Offset > info.Size() || !matches {
		return newFollowedAdapterFile(file, info)
	}
	if _, err := file.Seek(checkpoint.Offset, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("seek adapter checkpoint: %w", err)
	}
	return &followedAdapterFile{
		file:            file,
		identity:        adapterFileIdentity(info),
		offset:          checkpoint.Offset,
		committedOffset: checkpoint.Offset,
		line:            checkpoint.Line,
		prefix:          prefix,
		record:          adapterRecordBuilder{hasher: sha256.New()},
	}, nil
}

func openRegularAdapterFile(path string) (*os.File, os.FileInfo, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("stat adapter input: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, errors.New("adapter follow input must be a regular file")
	}
	return file, info, nil
}

func findAdapterFileIdentity(directory, identity string) (*os.File, os.FileInfo, error) {
	directoryHandle, err := os.Open(directory)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("open adapter rotation directory: %w", err)
	}
	defer func() { _ = directoryHandle.Close() }()
	// File.ReadDir with a positive count bounds allocation before directory
	// entries are materialized. Reading every entry and checking len afterward
	// would leave checkpoint recovery vulnerable to an oversized log directory.
	entries, err := directoryHandle.ReadDir(adapterFollowDirectoryMaxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("read adapter rotation directory: %w", err)
	}
	if len(entries) > adapterFollowDirectoryMaxEntries {
		return nil, nil, fmt.Errorf("adapter rotation directory exceeds %d entries", adapterFollowDirectoryMaxEntries)
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		candidate := filepath.Join(directory, entry.Name())
		file, info, openErr := openRegularAdapterFile(candidate)
		if openErr != nil {
			continue
		}
		if adapterFileIdentity(info) == identity {
			return file, info, nil
		}
		_ = file.Close()
	}
	return nil, nil, nil
}

func adapterFileIdentity(info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return fmt.Sprintf("fallback:%d:%d", info.ModTime().UTC().UnixNano(), info.Size())
	}
	return fmt.Sprintf("%x:%x", stat.Dev, stat.Ino)
}

func readAdapterFollowPrefix(file *os.File, info os.FileInfo, requested int) (adapterFollowPrefix, error) {
	length := requested
	if length == 0 {
		length = int(min(info.Size(), int64(adapterFollowPrefixBytes)))
	}
	if length < 0 || length > adapterFollowPrefixBytes || int64(length) > info.Size() {
		return adapterFollowPrefix{}, nil
	}
	if length == 0 {
		return adapterFollowPrefix{}, nil
	}
	buffer := make([]byte, length)
	count, err := file.ReadAt(buffer, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return adapterFollowPrefix{}, fmt.Errorf("read adapter input prefix: %w", err)
	}
	if count != length {
		return adapterFollowPrefix{}, nil
	}
	digest := sha256.Sum256(buffer)
	return adapterFollowPrefix{Bytes: length, Digest: hex.EncodeToString(digest[:])}, nil
}

func adapterFollowPrefixMatches(file *os.File, info os.FileInfo, expected adapterFollowPrefix) (bool, error) {
	if expected.Bytes == 0 {
		return true, nil
	}
	actual, err := readAdapterFollowPrefix(file, info, expected.Bytes)
	if err != nil {
		return false, err
	}
	return actual.Bytes == expected.Bytes && actual.Digest == expected.Digest, nil
}

func adapterFollowStatePath(directory, key, source string) (string, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", fmt.Errorf("create adapter state directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return "", fmt.Errorf("inspect adapter state directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("adapter state path must be a real directory")
	}
	digest := sha256.Sum256([]byte(key + "\x00" + source))
	return filepath.Join(directory, "suricata-"+hex.EncodeToString(digest[:])+".checkpoint"), nil
}

func loadAdapterFollowCheckpoint(path, source string) (adapterFollowCheckpoint, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return adapterFollowCheckpoint{}, nil
	}
	if err != nil {
		return adapterFollowCheckpoint{}, fmt.Errorf("open adapter checkpoint: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return adapterFollowCheckpoint{}, fmt.Errorf("stat adapter checkpoint: %w", err)
	}
	pathInfo, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || pathInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, pathInfo) {
		return adapterFollowCheckpoint{}, errors.New("adapter checkpoint must be a regular non-symlink file")
	}
	if info.Size() < 1 || info.Size() > adapterFollowCheckpointMaxBytes {
		return adapterFollowCheckpoint{}, errors.New("adapter checkpoint size is invalid")
	}
	decoder := json.NewDecoder(io.LimitReader(file, adapterFollowCheckpointMaxBytes+1))
	decoder.DisallowUnknownFields()
	var checkpoint adapterFollowCheckpoint
	if err := decoder.Decode(&checkpoint); err != nil {
		return adapterFollowCheckpoint{}, fmt.Errorf("decode adapter checkpoint: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return adapterFollowCheckpoint{}, errors.New("adapter checkpoint has trailing content")
	}
	if checkpoint.Version != 1 || checkpoint.Source != source || checkpoint.Identity == "" || len(checkpoint.Identity) > 128 || checkpoint.Offset < 0 || checkpoint.Line < 0 || checkpoint.PrefixBytes < 0 || checkpoint.PrefixBytes > adapterFollowPrefixBytes {
		return adapterFollowCheckpoint{}, errors.New("adapter checkpoint fields are invalid")
	}
	if checkpoint.PrefixBytes == 0 {
		if checkpoint.PrefixSHA256 != "" {
			return adapterFollowCheckpoint{}, errors.New("adapter checkpoint prefix is invalid")
		}
	} else if len(checkpoint.PrefixSHA256) != 64 {
		return adapterFollowCheckpoint{}, errors.New("adapter checkpoint prefix digest is invalid")
	} else if _, err := hex.DecodeString(checkpoint.PrefixSHA256); err != nil {
		return adapterFollowCheckpoint{}, errors.New("adapter checkpoint prefix digest is invalid")
	}
	return checkpoint, nil
}

func saveAdapterFollowCheckpoint(path string, checkpoint adapterFollowCheckpoint) error {
	data, err := json.Marshal(checkpoint)
	if err != nil {
		return fmt.Errorf("encode adapter checkpoint: %w", err)
	}
	data = append(data, '\n')
	if len(data) > adapterFollowCheckpointMaxBytes {
		return errors.New("adapter checkpoint exceeds size limit")
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".pending-adapter-checkpoint-*")
	if err != nil {
		return fmt.Errorf("create adapter checkpoint: %w", err)
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure adapter checkpoint: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		return fmt.Errorf("write adapter checkpoint: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync adapter checkpoint: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close adapter checkpoint: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("commit adapter checkpoint: %w", err)
	}
	committed = true
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open adapter state directory: %w", err)
	}
	defer directoryHandle.Close()
	if err := directoryHandle.Sync(); err != nil {
		return fmt.Errorf("sync adapter state directory: %w", err)
	}
	return nil
}

func waitAdapterFollowPoll(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
