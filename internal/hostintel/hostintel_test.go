package hostintel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseProcessesAndPrivilegeIndicators(t *testing.T) {
	processes := parseProcesses("  12  1  0 root /tmp/.launchd\n 44 12 501 isaiah /usr/bin/ssh\n", 10)
	if len(processes) != 2 {
		t.Fatalf("processes=%#v", processes)
	}
	indicators := processIndicators(processes[0])
	joined := strings.Join(indicators, ",")
	for _, expected := range []string{"temporary-path-execution", "privileged-user-writable-exec", "hidden-executable", "system-binary-name-mismatch"} {
		if !strings.Contains(joined, expected) {
			t.Fatalf("missing %s in %v", expected, indicators)
		}
	}
	if indicators := processIndicators(processes[1]); len(indicators) != 0 {
		t.Fatalf("ordinary process flagged: %v", indicators)
	}
}

func TestEventsUseBaselineForPersistenceChanges(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	path := "/Library/LaunchAgents/example.plist"
	previous := Snapshot{ObservedAt: now.Add(-time.Minute), Files: []FileArtifact{{Path: path, Mode: 0o644, SHA256: "old", ModTime: now.Add(-time.Hour)}}}
	current := Snapshot{ObservedAt: now, Files: []FileArtifact{{Path: path, Mode: 0o644, SHA256: "new", ModTime: now}}, Coverage: []string{"persistence paths"}}
	events := Events("sensor-test", current, &previous)
	if len(events) != 2 || events[1].Host == nil || !strings.Contains(strings.Join(events[1].Host.Indicators, ","), "persistence-change") {
		t.Fatalf("events=%#v", events)
	}
}

func TestEventsDetectProcessPrivilegeDriftFromBaseline(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	previous := Snapshot{ObservedAt: now.Add(-time.Minute), Processes: []Process{{PID: 10, UID: 501, Executable: "/opt/local/bin/worker"}}}
	current := Snapshot{ObservedAt: now, Processes: []Process{{PID: 11, UID: 0, Executable: "/opt/local/bin/worker"}}}
	events := Events("sensor-test", current, &previous)
	if len(events) != 2 || !strings.Contains(strings.Join(events[1].Host.Indicators, ","), "privilege-baseline-drift") {
		t.Fatalf("events=%#v", events)
	}
}

func TestFileIndicatorsRequireSuspiciousAttributes(t *testing.T) {
	ordinary := FileArtifact{Path: "/Library/LaunchAgents/known.plist", Mode: 0o644}
	if indicators := fileIndicators(ordinary); len(indicators) != 0 {
		t.Fatalf("ordinary persistence file flagged without a change: %v", indicators)
	}
	risky := FileArtifact{Path: "/tmp/.svc", Mode: os.FileMode(0o777)}
	joined := strings.Join(fileIndicators(risky), ",")
	if !strings.Contains(joined, "world-writable-executable") || !strings.Contains(joined, "temporary-path-executable") || !strings.Contains(joined, "hidden-executable-file") {
		t.Fatalf("risky file indicators=%s", joined)
	}
}

func TestParseDarwinMemoryUsesCurrentProtectionNotMaximum(t *testing.T) {
	output := `REGION TYPE                    START - END         [ VSIZE] PRT/MAX SHRMOD REGION DETAIL
__TEXT                      1000-2000 [ 4K] r-x/rwx SM=COW /System/test
Anonymous                   2000-3000 [ 4K] rwx/rwx SM=PRV
deleted map                 3000-4000 [ 4K] r-x/r-x SM=PRV /tmp/tool (deleted)`
	artifacts, regions := parseDarwinMemory(output, Process{PID: 42, Executable: "/tmp/tool"})
	if regions != 3 || len(artifacts) != 2 {
		t.Fatalf("regions=%d artifacts=%#v", regions, artifacts)
	}
	if artifacts[0].Protection != "rwx" || !strings.Contains(artifacts[1].Path, "(deleted)") {
		t.Fatalf("artifacts=%#v", artifacts)
	}
}

func TestCollectFilesBoundsEntriesAndTotalHashBytes(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "Library", "LaunchAgents")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.plist", "b.plist", "c.plist"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	entryBound := Options{WatchPaths: []string{root}, MaxFiles: 10, HashMaxBytes: 64, MaxFilesystemEntries: 2, MaxTotalHashBytes: 64}
	files, err := collectFiles(context.Background(), entryBound)
	if len(files) != 1 || err == nil || !strings.Contains(err.Error(), "filesystem entry budget reached") {
		t.Fatalf("entry-bound files=%d err=%v", len(files), err)
	}

	hashBound := entryBound
	hashBound.MaxFilesystemEntries = 100
	hashBound.MaxTotalHashBytes = 5
	files, err = collectFiles(context.Background(), hashBound)
	if len(files) != 3 || err == nil || !strings.Contains(err.Error(), "filesystem hash-byte budget reached") {
		t.Fatalf("hash-bound files=%d err=%v", len(files), err)
	}
	hashed := 0
	for _, file := range files {
		if file.SHA256 != "" {
			hashed++
		}
	}
	if hashed != 1 {
		t.Fatalf("hashed files=%d want=1: %#v", hashed, files)
	}

	missingRoots := []string{filepath.Join(t.TempDir(), "one"), filepath.Join(t.TempDir(), "two"), filepath.Join(t.TempDir(), "three")}
	files, err = collectFiles(context.Background(), Options{WatchPaths: missingRoots, MaxFilesystemEntries: 2})
	if len(files) != 0 || err == nil || !strings.Contains(err.Error(), "filesystem entry budget reached") {
		t.Fatalf("missing-root files=%d err=%v", len(files), err)
	}
}

func TestCollectFilesHonorsCanceledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	files, err := collectFiles(ctx, Options{WatchPaths: []string{t.TempDir()}, MaxFilesystemEntries: 10})
	if len(files) != 0 || err == nil || !strings.Contains(err.Error(), "host inspection canceled") {
		t.Fatalf("files=%#v err=%v", files, err)
	}
}

func TestUserPersistencePathsBoundsEnumeration(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for _, name := range []string{"alice", "bob", "carol"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths, inspected, err := userPersistencePaths(context.Background(), root, filepath.Join(".config", "autostart"), 2)
	if inspected != 2 || len(paths) != 2 || err == nil || !strings.Contains(err.Error(), "filesystem entry budget reached") {
		t.Fatalf("paths=%#v inspected=%d err=%v", paths, inspected, err)
	}
}

func TestCollectLinuxMemoryBoundsAttemptsBytesAndRegions(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	mapLine := "00400000-00401000 rwxp 00000000 00:00 0 /tmp/tool\n"
	for _, pid := range []int{101, 102} {
		directory := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "maps"), []byte(mapLine+mapLine), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	processes := []Process{{PID: 101, Executable: "/tmp/a"}, {PID: 102, Executable: "/tmp/b"}}

	_, regions, err := collectLinuxMemoryFrom(context.Background(), procRoot, processes, Options{MaxMemoryProcesses: 1, MaxMemoryRegions: 10, MaxMemoryBytes: 4096})
	if regions != 2 || err == nil || !strings.Contains(err.Error(), "process-attempt budget reached") {
		t.Fatalf("attempt-bound regions=%d err=%v", regions, err)
	}

	_, regions, err = collectLinuxMemoryFrom(context.Background(), procRoot, processes[:1], Options{MaxMemoryProcesses: 2, MaxMemoryRegions: 1, MaxMemoryBytes: 4096})
	if regions != 1 || err == nil || !strings.Contains(err.Error(), "memory region budget reached") {
		t.Fatalf("region-bound regions=%d err=%v", regions, err)
	}

	_, regions, err = collectLinuxMemoryFrom(context.Background(), procRoot, processes[:1], Options{MaxMemoryProcesses: 2, MaxMemoryRegions: 10, MaxMemoryBytes: 8})
	if regions != 0 || err == nil || !strings.Contains(err.Error(), "linux memory byte budget reached") {
		t.Fatalf("byte-bound regions=%d err=%v", regions, err)
	}
}

func TestCollectDarwinMemoryCountsFailedAttemptsAndBoundsOutput(t *testing.T) {
	t.Parallel()

	processes := []Process{{PID: 3, Executable: "/tmp/c"}, {PID: 1, Executable: "/tmp/a"}, {PID: 2, Executable: "/tmp/b"}}
	attempts := 0
	failedRunner := func(context.Context, Process, int64) ([]byte, error) {
		attempts++
		return nil, errors.New("permission denied")
	}
	_, _, err := collectDarwinMemoryWithRunner(context.Background(), processes, Options{MaxDarwinVMMapAttempts: 2, MaxDarwinVMMapOutputBytes: 1024, MaxMemoryRegions: 10}, failedRunner)
	if attempts != 2 || err == nil || !strings.Contains(err.Error(), "darwin vmmap attempt budget reached") {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}

	oversizedRunner := func(context.Context, Process, int64) ([]byte, error) {
		return []byte(strings.Repeat("x", 32)), nil
	}
	_, _, err = collectDarwinMemoryWithRunner(context.Background(), processes[:1], Options{MaxDarwinVMMapAttempts: 2, MaxDarwinVMMapOutputBytes: 8, MaxMemoryRegions: 10}, oversizedRunner)
	if err == nil || !strings.Contains(err.Error(), "darwin vmmap output budget reached") {
		t.Fatalf("oversized output err=%v", err)
	}
}

func TestCollectDarwinMemoryHonorsGlobalDeadline(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	runner := func(ctx context.Context, _ Process, _ int64) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	started := time.Now()
	_, _, err := collectDarwinMemoryWithRunner(ctx, []Process{{PID: 1, Executable: "/tmp/a"}}, Options{MaxDarwinVMMapAttempts: 1, MaxDarwinVMMapOutputBytes: 1024, MaxMemoryRegions: 10, MemoryProcessTimeout: time.Second}, runner)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("global deadline took %s", elapsed)
	}
	if err == nil || !strings.Contains(err.Error(), "host inspection deadline reached") {
		t.Fatalf("deadline err=%v", err)
	}
}

func TestBoundedOutputTerminatesCommandAtLimit(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "sh", "-c", "while :; do printf xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done")
	started := time.Now()
	output, err := boundedOutput(command, 128)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("boundedOutput took %s", elapsed)
	}
	if len(output) != 128 || err == nil || !strings.Contains(err.Error(), "output limit reached") {
		t.Fatalf("output bytes=%d err=%v", len(output), err)
	}
}

func TestInspectSurfacesFilesystemBudgetAsPartialReason(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Library", "LaunchAgents")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	snapshot, err := Inspect(context.Background(), Options{WatchPaths: []string{root}, MaxProcesses: 1, MaxFiles: 10, MaxFilesystemEntries: 1, MaxTotalHashBytes: 64, InspectionTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Inspect() err=%v snapshot=%+v", err, snapshot)
	}
	if !strings.Contains(snapshot.PartialReason, "filesystem entry budget reached") {
		t.Fatalf("PartialReason=%q", snapshot.PartialReason)
	}
}
