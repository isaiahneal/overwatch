package spool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

var ErrFull = errors.New("sensor spool is full; newest event rejected")

type Stats struct {
	Events      int   `json:"events"`
	Bytes       int64 `json:"bytes"`
	MaxBytes    int64 `json:"max_bytes"`
	Quarantined int   `json:"quarantined"`
	Overflows   int64 `json:"overflows"`
}

type Spool struct {
	directory string
	maxBytes  int64
	mu        sync.Mutex
	bytes     int64
	sequence  atomic.Uint64
	overflows atomic.Int64
}

// Inspect reports spool usage without creating directories or changing corrupt
// files. It is used by read-only diagnostics.
func Inspect(directory string, maxBytes int64) (Stats, error) {
	stats := Stats{MaxBytes: maxBytes}
	entries, err := os.ReadDir(filepath.Clean(directory))
	if errors.Is(err, os.ErrNotExist) {
		return stats, nil
	}
	if err != nil {
		return stats, fmt.Errorf("read spool: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			if entry.Name() == "quarantine" {
				quarantined, readErr := os.ReadDir(filepath.Join(filepath.Clean(directory), entry.Name()))
				if readErr != nil {
					return stats, fmt.Errorf("read quarantine: %w", readErr)
				}
				stats.Quarantined = len(quarantined)
			}
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return stats, fmt.Errorf("stat spool entry: %w", infoErr)
		}
		stats.Events++
		stats.Bytes += info.Size()
	}
	return stats, nil
}

func Open(directory string, maxBytes int64) (*Spool, error) {
	if maxBytes < 1<<20 {
		return nil, errors.New("spool max size must be at least 1 MiB")
	}
	clean := filepath.Clean(directory)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("create spool: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(clean, "quarantine"), 0o700); err != nil {
		return nil, fmt.Errorf("create quarantine: %w", err)
	}
	s := &Spool{directory: clean, maxBytes: maxBytes}
	entries, err := os.ReadDir(clean)
	if err != nil {
		return nil, fmt.Errorf("read spool: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("stat spool entry: %w", err)
		}
		s.bytes += info.Size()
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bytes+int64(len(data)) > s.maxBytes {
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
	defer func() {
		temporary.Close()
		if !committed {
			_ = os.Remove(temporaryName)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure spool event: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		return fmt.Errorf("write spool event: %w", err)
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
	s.bytes += int64(len(data))
	return nil
}

// Replay processes events oldest-first. A successful send deletes the durable item.
// A transient send failure stops replay so ordering is preserved. Corrupt items are
// quarantined and replay continues.
func (s *Spool) Replay(ctx context.Context, send func(context.Context, contracts.Event) error) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.entries()
	if err != nil {
		return 0, err
	}
	replayed := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return replayed, err
		}
		path := filepath.Join(s.directory, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return replayed, fmt.Errorf("read spool event: %w", err)
		}
		var event contracts.Event
		decoderErr := json.Unmarshal(data, &event)
		if decoderErr != nil || event.EventID == "" {
			if err := os.Rename(path, filepath.Join(s.directory, "quarantine", entry.Name()+".corrupt")); err != nil {
				return replayed, fmt.Errorf("quarantine corrupt event: %w", err)
			}
			s.bytes -= int64(len(data))
			continue
		}
		if err := send(ctx, event); err != nil {
			return replayed, err
		}
		if err := os.Remove(path); err != nil {
			return replayed, fmt.Errorf("remove replayed event: %w", err)
		}
		s.bytes -= int64(len(data))
		replayed++
	}
	return replayed, nil
}

func (s *Spool) Stats() (Stats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.entries()
	if err != nil {
		return Stats{}, err
	}
	quarantine, err := os.ReadDir(filepath.Join(s.directory, "quarantine"))
	if err != nil {
		return Stats{}, fmt.Errorf("read quarantine: %w", err)
	}
	return Stats{Events: len(entries), Bytes: s.bytes, MaxBytes: s.maxBytes, Quarantined: len(quarantine), Overflows: s.overflows.Load()}, nil
}

func (s *Spool) entries() ([]os.DirEntry, error) {
	entries, err := os.ReadDir(s.directory)
	if err != nil {
		return nil, fmt.Errorf("read spool: %w", err)
	}
	entries = slicesDeleteFunc(entries, func(entry os.DirEntry) bool { return entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") })
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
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

func slicesDeleteFunc[S ~[]E, E any](slice S, remove func(E) bool) S {
	result := slice[:0]
	for _, value := range slice {
		if !remove(value) {
			result = append(result, value)
		}
	}
	return result
}
