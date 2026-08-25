package spool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func validSpoolEvent(id string) contracts.Event {
	return contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        id,
		IdempotencyKey: id,
		SensorID:       "sensor",
		Kind:           contracts.EventSensorHealth,
		ObservedAt:     time.Now().UTC(),
		Health:         &contracts.SensorHealth{CaptureState: "running"},
		Evidence:       []contracts.Evidence{{ID: "evidence-" + id, Source: "spool-test", Summary: "valid durable event", Confidence: 1}},
	}
}

func TestReplayOrderCorruptionAndOverflow(t *testing.T) {
	directory := t.TempDir()
	spool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second"} {
		if err := spool.Enqueue(validSpoolEvent(id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, "000-corrupt.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var order []string
	count, err := spool.Replay(context.Background(), func(_ context.Context, event contracts.Event) error {
		order = append(order, event.EventID)
		return nil
	})
	if err != nil || count != 2 || len(order) != 2 || order[0] != "first" || order[1] != "second" {
		t.Fatalf("unexpected replay: count=%d order=%v err=%v", count, order, err)
	}
	stats, err := spool.Stats()
	if err != nil || stats.Quarantined != 1 || stats.Events != 0 {
		t.Fatalf("unexpected stats: %+v err=%v", stats, err)
	}
	large := contracts.Event{EventID: "large", Metadata: map[string]any{"blob": strings.Repeat("x", 1<<20)}}
	if err := spool.Enqueue(large); !errors.Is(err, ErrFull) {
		t.Fatalf("expected overflow, got %v", err)
	}
}

func TestReplayStopsOnSendFailure(t *testing.T) {
	spool, _ := Open(t.TempDir(), 1<<20)
	_ = spool.Enqueue(validSpoolEvent("event-1"))
	expected := errors.New("offline")
	count, err := spool.Replay(context.Background(), func(context.Context, contracts.Event) error { return expected })
	if count != 0 || !errors.Is(err, expected) {
		t.Fatalf("unexpected replay failure: count=%d err=%v", count, err)
	}
	stats, _ := spool.Stats()
	if stats.Events != 1 {
		t.Fatal("failed event was not retained")
	}
}

func TestReplayReconcilesSmallQueueWhenDirectoryTimestampIsUnchanged(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	cachedModTime := sensorSpool.directoryModTime
	event := validSpoolEvent("same-timestamp-injection")
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "000-injected.json"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(directory, cachedModTime, cachedModTime); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(cachedModTime) {
		t.Fatalf("restored directory modtime=%v want=%v", info.ModTime(), cachedModTime)
	}
	var delivered []string
	count, err := sensorSpool.Replay(context.Background(), func(_ context.Context, event contracts.Event) error {
		delivered = append(delivered, event.EventID)
		return nil
	})
	if err != nil || count != 1 || !slices.Equal(delivered, []string{event.EventID}) {
		t.Fatalf("same-timestamp replay count=%d deliveries=%v err=%v", count, delivered, err)
	}
}

func TestReplayDoesNotEagerlyRescanManyNonEventEntries(t *testing.T) {
	directory := t.TempDir()
	for index := 0; index < eagerReplayReconcileEvents+2; index++ {
		path := filepath.Join(directory, fmt.Sprintf("retained-%03d.txt", index))
		if err := os.WriteFile(path, []byte("retained"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	reconciliationsBeforeReplay := sensorSpool.reconciliations
	for attempt := 0; attempt < 10; attempt++ {
		count, replayErr := sensorSpool.Replay(context.Background(), func(context.Context, contracts.Event) error {
			t.Fatal("non-event root entry was delivered")
			return nil
		})
		if replayErr != nil || count != 0 {
			t.Fatalf("attempt=%d count=%d err=%v", attempt, count, replayErr)
		}
	}
	if sensorSpool.reconciliations != reconciliationsBeforeReplay {
		t.Fatalf("replay added %d full scans for a physically large root", sensorSpool.reconciliations-reconciliationsBeforeReplay)
	}
}

func TestReplayLimitPreservesOldestFirstBacklogAcrossPasses(t *testing.T) {
	sensorSpool, err := Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second", "third"} {
		if err := sensorSpool.Enqueue(validSpoolEvent(id)); err != nil {
			t.Fatal(err)
		}
	}
	var order []string
	send := func(_ context.Context, event contracts.Event) error {
		order = append(order, event.EventID)
		return nil
	}
	count, err := sensorSpool.ReplayLimit(context.Background(), 2, send)
	if err != nil || count != 2 {
		t.Fatalf("first replay count=%d err=%v", count, err)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Events != 1 {
		t.Fatalf("remaining stats=%+v err=%v", stats, err)
	}
	count, err = sensorSpool.ReplayLimit(context.Background(), 2, send)
	if err != nil || count != 1 {
		t.Fatalf("second replay count=%d err=%v", count, err)
	}
	if strings.Join(order, ",") != "first,second,third" {
		t.Fatalf("bounded replay reordered backlog: %v", order)
	}
}

func TestReplayLimitCountsQuarantinedPoisonRecordsTowardBound(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 3; index++ {
		poison := []byte(fmt.Sprintf(`{"schema_version":%d,"metadata":{"password":"must-not-survive"}}`, 99+index))
		name := filepath.Join(directory, fmt.Sprintf("%03d-poison.json", index))
		if err := os.WriteFile(name, poison, 0o600); err != nil {
			t.Fatal(err)
		}
		sensorSpool.bytes += int64(len(poison))
	}
	if err := sensorSpool.Enqueue(validSpoolEvent("later-valid")); err != nil {
		t.Fatal(err)
	}
	var delivered []string
	send := func(_ context.Context, event contracts.Event) error {
		delivered = append(delivered, event.EventID)
		return nil
	}
	count, err := sensorSpool.ReplayLimit(context.Background(), 2, send)
	if err != nil || count != 0 || len(delivered) != 0 {
		t.Fatalf("poison pass count=%d delivered=%v err=%v", count, delivered, err)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Events != 2 || stats.Quarantined != 2 {
		t.Fatalf("bounded poison stats=%+v err=%v", stats, err)
	}
	count, err = sensorSpool.ReplayLimit(context.Background(), 2, send)
	if err != nil || count != 1 || !slices.Equal(delivered, []string{"later-valid"}) {
		t.Fatalf("recovery pass count=%d delivered=%v err=%v", count, delivered, err)
	}
	stats, err = sensorSpool.Stats()
	if err != nil || stats.Events != 0 || stats.Quarantined != 3 {
		t.Fatalf("recovered poison stats=%+v err=%v", stats, err)
	}
}

func TestReplayQuarantinesSemanticallyInvalidEventWithoutBlockingLaterEvidence(t *testing.T) {
	directory := t.TempDir()
	spool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	poison := []byte(`{"schema_version":99,"event_id":"poison","idempotency_key":"poison","sensor_id":"sensor","kind":"sensor.health","observed_at":"2026-08-25T00:00:00Z","health":{"capture_state":"running"},"metadata":{"password":"must-not-survive"}}`)
	if err := os.WriteFile(filepath.Join(directory, "000-poison.json"), poison, 0o600); err != nil {
		t.Fatal(err)
	}
	spool.bytes += int64(len(poison))
	if err := spool.Enqueue(validSpoolEvent("later-valid")); err != nil {
		t.Fatal(err)
	}
	var replayed []string
	count, err := spool.Replay(context.Background(), func(_ context.Context, event contracts.Event) error {
		replayed = append(replayed, event.EventID)
		return nil
	})
	if err != nil || count != 1 || len(replayed) != 1 || replayed[0] != "later-valid" {
		t.Fatalf("count=%d replayed=%v err=%v", count, replayed, err)
	}
	entries, err := os.ReadDir(filepath.Join(directory, "quarantine"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine entries=%d err=%v", len(entries), err)
	}
	diagnostic, err := os.ReadFile(filepath.Join(directory, "quarantine", entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(diagnostic), "must-not-survive") || strings.Contains(string(diagnostic), "password") {
		t.Fatalf("quarantine retained raw invalid event: %s", diagnostic)
	}
	var record spoolQuarantineRecord
	if err := json.Unmarshal(diagnostic, &record); err != nil || record.RawRetained || record.SHA256 == "" || record.RecordBytes != int64(len(poison)) {
		t.Fatalf("diagnostic=%+v err=%v", record, err)
	}
}

func TestReplayQuarantinesOversizedOnDiskRecordWithoutReadingItIntoMemory(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "000-oversized.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	recordBytes := maximumRecordBytes + 1
	if err := file.Truncate(recordBytes); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	sensorSpool, err := Open(directory, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	sent := false
	count, err := sensorSpool.Replay(context.Background(), func(context.Context, contracts.Event) error {
		sent = true
		return nil
	})
	if err != nil || count != 0 || sent {
		t.Fatalf("oversized replay count=%d sent=%t err=%v", count, sent, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oversized raw record remains: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(directory, "quarantine"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine entries=%d err=%v", len(entries), err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "quarantine", entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var diagnostic spoolQuarantineRecord
	if err := json.Unmarshal(data, &diagnostic); err != nil {
		t.Fatal(err)
	}
	if diagnostic.RecordBytes != recordBytes || diagnostic.DigestBasis != "record-name-and-size" || diagnostic.RawRetained || diagnostic.SHA256 == "" {
		t.Fatalf("oversized diagnostic=%+v", diagnostic)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Events != 0 || stats.Bytes != 0 || stats.Quarantined != 1 {
		t.Fatalf("oversized stats=%+v err=%v", stats, err)
	}
}

func TestReplayRejectsSymlinkWithoutFollowingTargetOrCorruptingAccounting(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "spool")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "oversized-target")
	file, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maximumRecordBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "000-link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	sensorSpool, err := Open(directory, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	sent := false
	count, err := sensorSpool.Replay(context.Background(), func(context.Context, contracts.Event) error {
		sent = true
		return nil
	})
	if err != nil || count != 0 || sent {
		t.Fatalf("symlink replay count=%d sent=%t err=%v", count, sent, err)
	}
	if _, err := os.Lstat(link); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unsafe symlink remains: %v", err)
	}
	if info, err := os.Stat(target); err != nil || info.Size() != maximumRecordBytes+1 {
		t.Fatalf("external target changed: info=%v err=%v", info, err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("reconciliation followed the spool symlink and changed target mode to %o", info.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Join(directory, "quarantine"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine entries=%d err=%v", len(entries), err)
	}
	diagnosticBytes, err := os.ReadFile(filepath.Join(directory, "quarantine", entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var diagnostic spoolQuarantineRecord
	if err := json.Unmarshal(diagnosticBytes, &diagnostic); err != nil {
		t.Fatal(err)
	}
	if diagnostic.DigestBasis != "record-name-and-size" || diagnostic.RawRetained || diagnostic.SHA256 == "" {
		t.Fatalf("symlink diagnostic=%+v", diagnostic)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Events != 0 || stats.Bytes != 0 || stats.Quarantined != 1 {
		t.Fatalf("symlink stats=%+v err=%v", stats, err)
	}
	if err := sensorSpool.Enqueue(validSpoolEvent("after-symlink")); err != nil {
		t.Fatalf("spool did not recover after unsafe entry: %v", err)
	}
}

func TestReplayRecountsPostOpenInjectionAndGrowthBeforeEnqueue(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := sensorSpool.Enqueue(validSpoolEvent("retained")); err != nil {
		t.Fatal(err)
	}
	entries, err := sensorSpool.entries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("initial entries=%d err=%v", len(entries), err)
	}
	retainedPath := filepath.Join(directory, entries[0].Name())
	const grownBytes int64 = 3 << 20
	if err := os.Chmod(retainedPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(retainedPath, grownBytes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "000-injected.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	count, err := sensorSpool.ReplayLimit(context.Background(), 1, func(context.Context, contracts.Event) error {
		t.Fatal("corrupt injected record was delivered")
		return nil
	})
	if err != nil || count != 0 {
		t.Fatalf("injected replay count=%d err=%v", count, err)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Events != 1 || stats.Bytes != grownBytes || stats.Quarantined != 1 {
		t.Fatalf("recounted stats=%+v err=%v", stats, err)
	}
	large := validSpoolEvent("would-exceed-budget")
	large.Metadata = map[string]any{"bounded_test_data": strings.Repeat("x", 3<<19)}
	if err := sensorSpool.Enqueue(large); !errors.Is(err, ErrFull) {
		t.Fatalf("post-growth enqueue should respect actual disk use, got %v", err)
	}
	if info, err := os.Stat(retainedPath); err != nil || info.Size() != grownBytes {
		t.Fatalf("retained grown record changed: info=%v err=%v", info, err)
	}
}

func TestReplayPreservesRegularRecordOnTransientOpenFailure(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := sensorSpool.Enqueue(validSpoolEvent("transient-open")); err != nil {
		t.Fatal(err)
	}
	expected := errors.New("transient descriptor exhaustion")
	sensorSpool.openRecord = func(string) (*os.File, os.FileInfo, error) {
		return nil, nil, expected
	}
	count, err := sensorSpool.Replay(context.Background(), func(context.Context, contracts.Event) error {
		t.Fatal("record with a transient open failure was delivered")
		return nil
	})
	if count != 0 || !errors.Is(err, expected) {
		t.Fatalf("transient replay count=%d err=%v", count, err)
	}
	stats, statsErr := sensorSpool.Stats()
	if statsErr != nil || stats.Events != 1 || stats.Bytes <= 0 || stats.Quarantined != 0 {
		t.Fatalf("transient-open stats=%+v err=%v", stats, statsErr)
	}
}

func TestRemoveSpoolRecordPreservesIdentityMismatchForReplay(t *testing.T) {
	directory := t.TempDir()
	sensorSpool := &Spool{syncDirectory: syncDirectory}
	path := filepath.Join(directory, "original.json")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, expected, err := openSpoolRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sensorSpool.removeSpoolRecord(path, expected); err == nil || !strings.Contains(err.Error(), "replacement preserved") {
		t.Fatalf("identity mismatch error=%v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".removing-") || !strings.HasSuffix(entries[0].Name(), ".json") {
		t.Fatalf("preserved entries=%v err=%v", entries, err)
	}
	data, err := os.ReadFile(filepath.Join(directory, entries[0].Name()))
	if err != nil || string(data) != "replacement" {
		t.Fatalf("preserved replacement=%q err=%v", data, err)
	}
}

func TestReplayPinsOriginalDescriptorUntilReplacementCheck(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := sensorSpool.Enqueue(validSpoolEvent("descriptor-pinning")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var path string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			path = filepath.Join(directory, entry.Name())
			break
		}
	}
	if path == "" {
		t.Fatal("queued spool record was not found")
	}
	var opened *os.File
	sensorSpool.openRecord = func(path string) (*os.File, os.FileInfo, error) {
		file, info, openErr := openSpoolRecord(path)
		opened = file
		return file, info, openErr
	}
	replacementEvent := validSpoolEvent("descriptor-replacement")
	replacement, err := json.Marshal(replacementEvent)
	if err != nil {
		t.Fatal(err)
	}
	replacement = append(replacement, '\n')
	var firstDelivered []string
	count, err := sensorSpool.Replay(context.Background(), func(_ context.Context, event contracts.Event) error {
		firstDelivered = append(firstDelivered, event.EventID)
		if opened == nil {
			return errors.New("replay descriptor was not captured")
		}
		if _, statErr := opened.Stat(); statErr != nil {
			return fmt.Errorf("replay descriptor closed before delivery: %w", statErr)
		}
		if removeErr := os.Remove(path); removeErr != nil {
			return removeErr
		}
		return os.WriteFile(path, replacement, 0o600)
	})
	if count != 0 || err == nil || !strings.Contains(err.Error(), "replacement preserved") {
		t.Fatalf("replacement replay count=%d err=%v", count, err)
	}
	if !slices.Equal(firstDelivered, []string{"descriptor-pinning"}) {
		t.Fatalf("first replay deliveries=%v", firstDelivered)
	}
	if _, statErr := opened.Stat(); statErr == nil {
		t.Fatal("replay descriptor remained open after the replacement check")
	}
	entries, err = os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	preserved := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".removing-") && strings.HasSuffix(entry.Name(), ".json") {
			data, readErr := os.ReadFile(filepath.Join(directory, entry.Name()))
			if readErr != nil || !bytes.Equal(data, replacement) {
				t.Fatalf("preserved replacement=%q err=%v", data, readErr)
			}
			preserved = true
			break
		}
	}
	if !preserved {
		t.Fatal("replacement was not preserved under a replayable detached name")
	}
	var secondDelivered []string
	count, err = sensorSpool.Replay(context.Background(), func(_ context.Context, event contracts.Event) error {
		secondDelivered = append(secondDelivered, event.EventID)
		return nil
	})
	if err != nil || count != 1 || !slices.Equal(secondDelivered, []string{replacementEvent.EventID}) {
		t.Fatalf("second replay count=%d deliveries=%v err=%v", count, secondDelivered, err)
	}
}

func TestEnqueueAndBoundedReplayUseAmortizedDirectoryReconciliation(t *testing.T) {
	sensorSpool, err := Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	const eventCount = 128
	for index := 0; index < eventCount; index++ {
		if err := sensorSpool.Enqueue(validSpoolEvent(fmt.Sprintf("amortized-%04d", index))); err != nil {
			t.Fatalf("enqueue %d: %v", index, err)
		}
	}
	if sensorSpool.reconciliations > 10 {
		t.Fatalf("enqueue performed %d full reconciliations for %d events", sensorSpool.reconciliations, eventCount)
	}
	reconciliationsBeforeReplay := sensorSpool.reconciliations
	replayed := 0
	for replayed < eventCount {
		count, err := sensorSpool.ReplayLimit(context.Background(), 64, func(context.Context, contracts.Event) error { return nil })
		if err != nil || count == 0 {
			t.Fatalf("bounded replay count=%d total=%d err=%v", count, replayed, err)
		}
		replayed += count
	}
	if sensorSpool.reconciliations != reconciliationsBeforeReplay {
		t.Fatalf("bounded drain added %d full directory reconciliations", sensorSpool.reconciliations-reconciliationsBeforeReplay)
	}
}

func TestOpenCleansPendingWritesAndAccountsAllRootFiles(t *testing.T) {
	directory := t.TempDir()
	pending := filepath.Join(directory, ".pending-crash")
	unknown := filepath.Join(directory, "operator-note")
	committed := filepath.Join(directory, "000-committed.json")
	if err := os.WriteFile(pending, []byte("pending-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unknown, []byte("unknown-root-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(committed, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("crash-left pending write remains: %v", err)
	}
	stats, err := sensorSpool.Stats()
	wantBytes := int64(len("unknown-root-bytes") + len("{}"))
	if err != nil || stats.Events != 1 || stats.Bytes != wantBytes {
		t.Fatalf("root accounting=%+v want_bytes=%d err=%v", stats, wantBytes, err)
	}
	if sensorSpool.rootEntries != 3 { // quarantine directory, unknown file, committed event
		t.Fatalf("physical root entries=%d want 3", sensorSpool.rootEntries)
	}
}

func TestEnqueueReservesPhysicalRootEntryCapacity(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	// Model an authoritative reconciliation with exactly one physical slot left.
	// CreateTemp consumes that slot and rename preserves the same entry count.
	sensorSpool.rootEntries = maximumRootEntries - 1
	sensorSpool.directoryModTime = info.ModTime()
	sensorSpool.nextReconcileEvents = MaximumEvents
	if err := sensorSpool.Enqueue(validSpoolEvent("last-root-entry-slot")); err != nil {
		t.Fatalf("enqueue with one physical root slot left: %v", err)
	}
	if sensorSpool.rootEntries != maximumRootEntries {
		t.Fatalf("physical root entries=%d want %d", sensorSpool.rootEntries, maximumRootEntries)
	}
	// The next enqueue must fail before CreateTemp adds one entry beyond the cap.
	if err := sensorSpool.Enqueue(validSpoolEvent("root-entry-capacity")); !errors.Is(err, ErrFull) {
		t.Fatalf("enqueue at physical root-entry limit error=%v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("enqueue created a root entry after capacity rejection: %v", entries)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") {
			t.Fatalf("capacity rejection leaked pending root entry %q", entry.Name())
		}
	}
}

func TestEnqueueBudgetCheckCannotOverflow(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupted or stale cache values must fail closed instead of wrapping when
	// the incoming record size is added or subtracted from the budget.
	for _, used := range []int64{1<<63 - 1, -1 << 63} {
		sensorSpool.bytes = used
		sensorSpool.directoryModTime = info.ModTime()
		sensorSpool.nextReconcileEvents = MaximumEvents
		if err := sensorSpool.Enqueue(validSpoolEvent("overflow-safe-budget")); !errors.Is(err, ErrFull) {
			t.Fatalf("enqueue with unsafe cached byte use %d error=%v", used, err)
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "quarantine" {
		t.Fatalf("overflowing budget check created a root entry: %v", entries)
	}
}

func TestReconciliationSymlinkSwapDoesNotChangeExternalTargetMode(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "spool")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	manual := filepath.Join(directory, "000-manual.json")
	if err := os.WriteFile(manual, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external-target")
	if err := os.WriteFile(target, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(manual, 0o600); err != nil {
		t.Fatal(err)
	}
	swapped := false
	err = sensorSpool.refreshBytesWithLstatLocked(func(path string) (os.FileInfo, error) {
		info, statErr := os.Lstat(path)
		if statErr == nil && path == manual && !swapped {
			if removeErr := os.Remove(path); removeErr != nil {
				t.Fatalf("remove inspected record: %v", removeErr)
			}
			if linkErr := os.Symlink(target, path); linkErr != nil {
				t.Fatalf("swap inspected record for symlink: %v", linkErr)
			}
			swapped = true
		}
		return info, statErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if !swapped {
		t.Fatal("test did not swap the inspected record path")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("reconciliation followed the swapped symlink and changed external target mode to %o", info.Mode().Perm())
	}
}

func TestEnqueueSealsCommittedFileThroughOpenDescriptor(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := sensorSpool.Enqueue(validSpoolEvent("sealed")); err != nil {
		t.Fatal(err)
	}
	entries, err := sensorSpool.entries()
	if err != nil || len(entries) != 1 {
		t.Fatalf("committed entries=%d err=%v", len(entries), err)
	}
	info, err := os.Lstat(filepath.Join(directory, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("committed event mode=%o want 400", info.Mode().Perm())
	}
}

func TestReadDirectoryBoundedRejectsExcessEntriesWithoutLoadingAll(t *testing.T) {
	directory := t.TempDir()
	for index := 0; index < 3; index++ {
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("%d", index)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readDirectoryBounded(directory, 2); !errors.Is(err, ErrEntryLimit) {
		t.Fatalf("bounded directory error=%v", err)
	}
}

func TestEnqueueReportsDirectorySyncFailureButPreservesRenamedEvent(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	expected := errors.New("directory sync unavailable")
	sensorSpool.syncDirectory = func(string) error { return expected }
	if err := sensorSpool.Enqueue(validSpoolEvent("sync-failure")); !errors.Is(err, expected) {
		t.Fatalf("enqueue sync error=%v", err)
	}
	if sensorSpool.rootEntries != 2 { // quarantine directory and renamed event
		t.Fatalf("renamed event was not retained in physical root accounting: %d", sensorSpool.rootEntries)
	}
	sensorSpool.syncDirectory = syncDirectory
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Events != 1 || stats.Bytes <= 0 {
		t.Fatalf("durable rename after sync failure stats=%+v err=%v", stats, err)
	}
}

func TestOpenRejectsUnboundedConfiguredSpoolBudget(t *testing.T) {
	if _, err := Open(t.TempDir(), MaximumBytes+1); err == nil {
		t.Fatal("unbounded spool budget was accepted")
	}
}

func TestInspectDoesNotCreateMissingSpool(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "missing")
	stats, err := Inspect(directory, 1<<20)
	if err != nil || stats.Events != 0 || stats.MaxBytes != 1<<20 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only inspection created the spool: %v", err)
	}
}

func TestQuarantineAdapterStoresBoundedMetadataWithoutRawRecord(t *testing.T) {
	directory := t.TempDir()
	sensorSpool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"timestamp":"bad","event_type":"alert","payload":"SECRET-PAYLOAD"}`)
	occurredAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	if err := sensorSpool.QuarantineAdapter(AdapterFailure{Adapter: "suricata", Input: "/private/input/eve.json", Line: 7, Raw: raw, Reason: "invalid timestamp", OccurredAt: occurredAt}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(directory, "quarantine"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine entries=%d err=%v", len(entries), err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "quarantine", entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "SECRET-PAYLOAD") {
		t.Fatal("adapter quarantine retained raw payload content")
	}
	var record adapterQuarantineRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.Adapter != "suricata" || record.Input != "eve.json" || record.Line != 7 || record.RecordBytes != len(raw) || record.EventType != "alert" || record.SHA256 == "" || record.RawRetained || !record.QuarantinedAt.Equal(occurredAt) {
		t.Fatalf("unexpected quarantine record: %+v", record)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Quarantined != 1 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
}

func TestQuarantineAdapterRejectsUnboundedOrInvalidMetadata(t *testing.T) {
	sensorSpool, _ := Open(t.TempDir(), 1<<20)
	if err := sensorSpool.QuarantineAdapter(AdapterFailure{Adapter: "unknown", Line: 1, Raw: []byte("x"), Reason: "bad"}); err == nil {
		t.Fatal("unsupported adapter was accepted")
	}
	longReason := strings.Repeat("x", maxAdapterFailureReason+100)
	if err := sensorSpool.QuarantineAdapter(AdapterFailure{Adapter: "zeek", Input: "conn.log", Line: 1, Raw: []byte("x"), Reason: longReason}); err != nil {
		t.Fatalf("bounded reason should be truncated safely: %v", err)
	}
}

func FuzzSpoolRecordDecoding(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"event_id":"fixture","sensor_id":"sensor","kind":"network.observation"}`))
	f.Add([]byte("{"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			return
		}
		var event contracts.Event
		_ = json.Unmarshal(raw, &event)
		_ = adapterEventType(raw)
	})
}
