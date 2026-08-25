package hostintel

import (
	"os"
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
