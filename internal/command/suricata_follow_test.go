package command

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type adapterFollowResult struct {
	stats adapterReplayStats
	err   error
}

func TestFollowAdapterWaitsForCompleteLinesAndResumesCheckpoint(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "eve.json")
	stateDirectory := filepath.Join(directory, "state")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	emitted := make(chan string, 8)
	cancel, result := startAdapterFollower(t, path, stateDirectory, emitted, nil)
	appendAdapterTestData(t, path, "partial")
	select {
	case value := <-emitted:
		t.Fatalf("unterminated record emitted early: %q", value)
	case <-time.After(40 * time.Millisecond):
	}
	appendAdapterTestData(t, path, "-complete\nsecond\n")
	if got := awaitAdapterTestValue(t, emitted); got != "partial-complete" {
		t.Fatalf("first record=%q", got)
	}
	if got := awaitAdapterTestValue(t, emitted); got != "second" {
		t.Fatalf("second record=%q", got)
	}
	waitAdapterCheckpointOffset(t, stateDirectory, path, int64(len("partial-complete\nsecond\n")))
	cancel()
	first := awaitAdapterFollowResult(t, result)
	if !errors.Is(first.err, context.Canceled) || first.stats.Normalized != 2 {
		t.Fatalf("first follow result=%+v", first)
	}

	appendAdapterTestData(t, path, "third\n")
	restarted := make(chan string, 4)
	cancelRestart, restartResult := startAdapterFollower(t, path, stateDirectory, restarted, nil)
	if got := awaitAdapterTestValue(t, restarted); got != "third" {
		t.Fatalf("checkpoint replayed the wrong record: %q", got)
	}
	select {
	case duplicate := <-restarted:
		t.Fatalf("checkpoint replayed a committed record: %q", duplicate)
	case <-time.After(40 * time.Millisecond):
	}
	cancelRestart()
	second := awaitAdapterFollowResult(t, restartResult)
	if !errors.Is(second.err, context.Canceled) || second.stats.Normalized != 1 {
		t.Fatalf("restart follow result=%+v", second)
	}
}

func TestFollowAdapterRecoversAndDrainsRenamedFileAfterRestart(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "eve.json")
	rotated := path + ".1"
	stateDirectory := filepath.Join(directory, "state")
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	emitted := make(chan string, 8)
	cancel, result := startAdapterFollower(t, path, stateDirectory, emitted, nil)
	if got := awaitAdapterTestValue(t, emitted); got != "first" {
		t.Fatalf("first record=%q", got)
	}
	waitAdapterCheckpointOffset(t, stateDirectory, path, int64(len("first\n")))
	cancel()
	_ = awaitAdapterFollowResult(t, result)

	appendAdapterTestData(t, path, "rotated-tail\n")
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	restarted := make(chan string, 8)
	cancelRestart, restartResult := startAdapterFollower(t, path, stateDirectory, restarted, nil)
	if got := awaitAdapterTestValue(t, restarted); got != "rotated-tail" {
		t.Fatalf("renamed inode tail=%q", got)
	}
	if got := awaitAdapterTestValue(t, restarted); got != "new-file" {
		t.Fatalf("new inode record=%q", got)
	}
	cancelRestart()
	restart := awaitAdapterFollowResult(t, restartResult)
	if !errors.Is(restart.err, context.Canceled) || restart.stats.Normalized != 2 {
		t.Fatalf("rotation follow result=%+v", restart)
	}
}

func TestFindAdapterFileIdentityRejectsDirectoryOverflowBeforeCandidateScan(t *testing.T) {
	directory := t.TempDir()
	for index := 0; index <= adapterFollowDirectoryMaxEntries; index++ {
		path := filepath.Join(directory, fmt.Sprintf("eve.json.%03d", index))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file, _, err := findAdapterFileIdentity(directory, "missing-inode")
	if file != nil {
		_ = file.Close()
		t.Fatal("oversized rotation directory unexpectedly returned a file")
	}
	if err == nil || !strings.Contains(err.Error(), "exceeds 256 entries") {
		t.Fatalf("oversized rotation directory error=%v", err)
	}
}

func TestFollowedAdapterReadProgressResetsRotationDrainCounter(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "eve.json.1")
	if err := os.WriteFile(path, []byte("late-write"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	current := &followedAdapterFile{file: file, identity: "rotated-inode", rotationEOFs: adapterFollowRotationDrainPolls - 1}
	stats := adapterReplayStats{Diagnostics: []string{}}
	progressed, err := current.readAvailable(t.Context(), path, filepath.Join(directory, "unused-checkpoint.json"), adapterFollowOptions{
		Adapter:       "suricata",
		MaximumRecord: maxAdapterReplayRecordBytes,
		Parse: func(raw []byte) (contracts.Event, error) {
			return contracts.Event{EventID: string(raw)}, nil
		},
		Emit: func(contracts.Event) error { return nil },
	}, &stats)
	if err != nil {
		t.Fatal(err)
	}
	if !progressed || current.rotationEOFs != 0 || current.record.bytes != len("late-write") {
		t.Fatalf("late write progressed=%v rotation_eofs=%d buffered=%d", progressed, current.rotationEOFs, current.record.bytes)
	}
}

func TestFollowAdapterDetectsSameInodeTruncateAndRewrite(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "eve.json")
	if err := os.WriteFile(path, []byte("aaaa\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emitted := make(chan string, 8)
	cancel, result := startAdapterFollower(t, path, filepath.Join(directory, "state"), emitted, nil)
	if got := awaitAdapterTestValue(t, emitted); got != "aaaa" {
		t.Fatalf("initial record=%q", got)
	}
	// Keep the replacement exactly the same size. Size-only followers miss this
	// copytruncate race; the stable-prefix check must force a safe replay.
	if err := os.WriteFile(path, []byte("bbbb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := awaitAdapterTestValue(t, emitted); got != "bbbb" {
		t.Fatalf("rewritten record=%q", got)
	}
	cancel()
	followed := awaitAdapterFollowResult(t, result)
	if !errors.Is(followed.err, context.Canceled) || followed.stats.Normalized != 2 {
		t.Fatalf("truncate follow result=%+v", followed)
	}
}

func TestFollowAdapterBoundsAndQuarantinesOversizedRecordThenContinues(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "eve.json")
	oversized := strings.Repeat("x", maxAdapterReplayRecordBytes+1)
	if err := os.WriteFile(path, []byte(oversized+"\nvalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emitted := make(chan string, 4)
	quarantined := make(chan spool.AdapterFailure, 1)
	cancel, result := startAdapterFollower(t, path, filepath.Join(directory, "state"), emitted, func(failure spool.AdapterFailure) error {
		quarantined <- failure
		return nil
	})
	if got := awaitAdapterTestValue(t, emitted); got != "valid" {
		t.Fatalf("valid record after oversized input=%q", got)
	}
	select {
	case failure := <-quarantined:
		if failure.RecordBytes != maxAdapterReplayRecordBytes+1 || len(failure.Digest) != 64 || failure.Line != 1 {
			t.Fatalf("quarantine failure=%+v", failure)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("oversized record was not quarantined")
	}
	cancel()
	followed := awaitAdapterFollowResult(t, result)
	if !errors.Is(followed.err, context.Canceled) || followed.stats.Normalized != 1 || followed.stats.Malformed != 1 || followed.stats.Oversized != 1 || followed.stats.Quarantined != 1 {
		t.Fatalf("oversized follow result=%+v", followed)
	}
}

func TestFollowAdapterQuarantinesPartialRecordWhenFileRotates(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "eve.json")
	if err := os.WriteFile(path, []byte("unterminated"), 0o600); err != nil {
		t.Fatal(err)
	}
	emitted := make(chan string, 4)
	quarantined := make(chan spool.AdapterFailure, 1)
	cancel, result := startAdapterFollower(t, path, filepath.Join(directory, "state"), emitted, func(failure spool.AdapterFailure) error {
		quarantined <- failure
		return nil
	})
	// Give the follower one poll to retain the partial record before rotation.
	time.Sleep(20 * time.Millisecond)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("complete\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := awaitAdapterTestValue(t, emitted); got != "complete" {
		t.Fatalf("new file record=%q", got)
	}
	select {
	case failure := <-quarantined:
		if failure.RecordBytes != len("unterminated") || !strings.Contains(failure.Reason, "unterminated record") {
			t.Fatalf("partial quarantine=%+v", failure)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rotated partial record was not quarantined")
	}
	cancel()
	followed := awaitAdapterFollowResult(t, result)
	if followed.stats.Malformed != 1 || followed.stats.Quarantined != 1 || followed.stats.Normalized != 1 {
		t.Fatalf("partial rotation stats=%+v err=%v", followed.stats, followed.err)
	}
}

func TestFollowAdapterDoesNotCheckpointAQuarantineFailure(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "eve.json")
	stateDirectory := filepath.Join(directory, "state")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", maxAdapterReplayRecordBytes+1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emitted := make(chan string, 1)
	expected := errors.New("quarantine unavailable")
	_, result := startAdapterFollower(t, path, stateDirectory, emitted, func(spool.AdapterFailure) error { return expected })
	followed := awaitAdapterFollowResult(t, result)
	if followed.err == nil || !strings.Contains(followed.err.Error(), "checkpoint was not advanced") || followed.stats.QuarantineFailures != 1 {
		t.Fatalf("quarantine failure result=%+v", followed)
	}
	source, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	statePath, err := adapterFollowStatePath(stateDirectory, "sensor-test", filepath.Clean(source))
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := loadAdapterFollowCheckpoint(statePath, filepath.Clean(source))
	if err != nil {
		t.Fatal(err)
	}
	if checkpoint.Offset != 0 {
		t.Fatalf("failed quarantine advanced checkpoint to %d", checkpoint.Offset)
	}
}

func TestFollowAdapterCancellationWhileSourceIsMissing(t *testing.T) {
	directory := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan adapterFollowResult, 1)
	go func() {
		stats, err := followAdapter(ctx, adapterFollowOptions{
			Path:             filepath.Join(directory, "missing.json"),
			Adapter:          "suricata",
			StateDirectory:   filepath.Join(directory, "state"),
			CheckpointKey:    "sensor-test",
			PollInterval:     5 * time.Millisecond,
			RotationEOFCount: 2,
			Parse: func(raw []byte) (contracts.Event, error) {
				return contracts.Event{EventID: string(raw)}, nil
			},
			Emit: func(contracts.Event) error { return nil },
		})
		result <- adapterFollowResult{stats: stats, err: err}
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	followed := awaitAdapterFollowResult(t, result)
	if !errors.Is(followed.err, context.Canceled) {
		t.Fatalf("missing-source cancellation err=%v", followed.err)
	}
}

func startAdapterFollower(t *testing.T, path, stateDirectory string, emitted chan<- string, quarantine func(spool.AdapterFailure) error) (context.CancelFunc, <-chan adapterFollowResult) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan adapterFollowResult, 1)
	go func() {
		stats, err := followAdapter(ctx, adapterFollowOptions{
			Path:             path,
			Adapter:          "suricata",
			StateDirectory:   stateDirectory,
			CheckpointKey:    "sensor-test",
			PollInterval:     5 * time.Millisecond,
			RotationEOFCount: 2,
			Parse: func(raw []byte) (contracts.Event, error) {
				return contracts.Event{EventID: string(raw)}, nil
			},
			Emit: func(event contracts.Event) error {
				emitted <- event.EventID
				return nil
			},
			Quarantine: quarantine,
		})
		result <- adapterFollowResult{stats: stats, err: err}
	}()
	return cancel, result
}

func appendAdapterTestData(t *testing.T, path, value string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(value); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func awaitAdapterTestValue(t *testing.T, values <-chan string) string {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for followed adapter record")
		return ""
	}
}

func awaitAdapterFollowResult(t *testing.T, result <-chan adapterFollowResult) adapterFollowResult {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for adapter follower shutdown")
		return adapterFollowResult{}
	}
}

func waitAdapterCheckpointOffset(t *testing.T, stateDirectory, path string, want int64) {
	t.Helper()
	source, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	statePath, err := adapterFollowStatePath(stateDirectory, "sensor-test", filepath.Clean(source))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		checkpoint, loadErr := loadAdapterFollowCheckpoint(statePath, filepath.Clean(source))
		if loadErr == nil && checkpoint.Offset >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("adapter checkpoint did not reach offset %d", want)
}
