package hostintel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type Options struct {
	WatchPaths                []string
	MaxProcesses              int
	MaxFiles                  int
	HashMaxBytes              int64
	MaxFilesystemEntries      int
	MaxTotalHashBytes         int64
	MaxMemoryProcesses        int
	MaxMemoryRegions          int
	MaxMemoryBytes            int64
	MaxDarwinVMMapAttempts    int
	MaxDarwinVMMapOutputBytes int64
	InspectionTimeout         time.Duration
	MemoryProcessTimeout      time.Duration
}

const (
	defaultFilesystemEntries      = 100_000
	hardMaxFilesystemEntries      = 1_000_000
	defaultTotalHashBytes         = int64(64 << 20)
	hardMaxTotalHashBytes         = int64(1 << 30)
	defaultMemoryProcesses        = 512
	hardMaxMemoryProcesses        = 4096
	defaultMemoryRegions          = 65_536
	hardMaxMemoryRegions          = 1_000_000
	defaultMemoryBytes            = int64(64 << 20)
	hardMaxMemoryBytes            = int64(256 << 20)
	defaultDarwinVMMapAttempts    = 2
	hardMaxDarwinVMMapAttempts    = 16
	defaultDarwinVMMapOutputBytes = int64(16 << 20)
	hardMaxDarwinVMMapOutputBytes = int64(64 << 20)
	defaultInspectionTimeout      = 30 * time.Second
	hardMaxInspectionTimeout      = 2 * time.Minute
	defaultMemoryProcessTimeout   = 5 * time.Second
	hardMaxMemoryProcessTimeout   = 15 * time.Second
)

type Process struct {
	PID        int
	ParentPID  int
	UID        int
	Username   string
	Executable string
}

type FileArtifact struct {
	Path    string
	Mode    fs.FileMode
	Size    int64
	ModTime time.Time
	SHA256  string
}

type MemoryArtifact struct {
	PID        int
	Executable string
	Path       string
	Protection string
}

type Snapshot struct {
	ObservedAt    time.Time
	Processes     []Process
	Files         []FileArtifact
	Memory        []MemoryArtifact
	MemoryRegions int
	Coverage      []string
	PartialReason string
}

// Inspect performs a bounded metadata-only host inspection. It intentionally
// does not collect process arguments, environment variables, or file contents.
func Inspect(ctx context.Context, options Options) (Snapshot, error) {
	options = normalizedOptions(options)
	inspectionContext, cancel := context.WithTimeout(ctx, options.InspectionTimeout)
	defer cancel()
	snapshot := Snapshot{ObservedAt: time.Now().UTC(), Coverage: []string{"process metadata", "persistence paths", "temporary executable paths"}}
	processes, processErr := collectProcesses(inspectionContext, options.MaxProcesses)
	snapshot.Processes = processes
	files, fileErr := collectFiles(inspectionContext, options)
	snapshot.Files = files
	var memoryErr error
	if runtime.GOOS == "linux" {
		snapshot.Coverage = append(snapshot.Coverage, "executable memory mappings")
		snapshot.Memory, snapshot.MemoryRegions, memoryErr = collectLinuxMemory(inspectionContext, processes, options)
	} else if runtime.GOOS == "darwin" && len(processes) > 0 {
		snapshot.Memory, snapshot.MemoryRegions, memoryErr = collectDarwinMemory(inspectionContext, processes, options)
		if memoryErr == nil {
			snapshot.Coverage = append(snapshot.Coverage, "bounded executable memory mappings")
		} else {
			snapshot.Coverage = append(snapshot.Coverage, "memory map inspection partial on darwin")
		}
	} else {
		snapshot.Coverage = append(snapshot.Coverage, "memory map inspection unavailable on "+runtime.GOOS)
	}
	var failures []string
	if processErr != nil {
		failures = append(failures, processErr.Error())
	}
	if fileErr != nil {
		failures = append(failures, fileErr.Error())
	}
	if memoryErr != nil {
		failures = append(failures, memoryErr.Error())
	}
	if inspectionContext.Err() != nil {
		failures = append(failures, contextPartialReason(inspectionContext.Err()).Error())
	}
	snapshot.PartialReason = strings.Join(unique(failures), "; ")
	if len(snapshot.Processes) == 0 && len(snapshot.Files) == 0 && (processErr != nil || fileErr != nil) {
		return snapshot, errors.Join(processErr, fileErr)
	}
	return snapshot, nil
}

// Events converts a snapshot into explainable facts and behavior signals. The
// previous snapshot is used only to distinguish new persistence changes from a
// stable installed baseline.
func Events(sensorID string, current Snapshot, previous *Snapshot) []contracts.Event {
	events := []contracts.Event{coverageEvent(sensorID, current)}
	previousFiles := map[string]FileArtifact{}
	previousProcessUIDs := map[string]map[int]bool{}
	if previous != nil {
		for _, file := range previous.Files {
			previousFiles[file.Path] = file
		}
		for _, process := range previous.Processes {
			if previousProcessUIDs[process.Executable] == nil {
				previousProcessUIDs[process.Executable] = map[int]bool{}
			}
			previousProcessUIDs[process.Executable][process.UID] = true
		}
	}
	for _, process := range current.Processes {
		indicators := processIndicators(process)
		if previous != nil && process.UID == 0 {
			priorUIDs := previousProcessUIDs[process.Executable]
			if len(priorUIDs) > 0 && !priorUIDs[0] {
				indicators = append(indicators, "privilege-baseline-drift")
			}
		}
		indicators = unique(indicators)
		if len(indicators) == 0 {
			continue
		}
		host := contracts.HostObservation{Type: "process", Subject: process.Executable, PID: process.PID, ParentPID: process.ParentPID, UID: process.UID, Username: process.Username, Executable: process.Executable, Indicators: indicators}
		events = append(events, signalEvent(sensorID, current.ObservedAt, host))
	}
	for _, file := range current.Files {
		indicators := fileIndicators(file)
		if previous != nil && (isPersistencePath(file.Path) || relevantTemporaryArtifact(file)) {
			prior, existed := previousFiles[file.Path]
			if !existed || prior.SHA256 != file.SHA256 || prior.Mode != file.Mode || !prior.ModTime.Equal(file.ModTime) {
				if isPersistencePath(file.Path) {
					indicators = append(indicators, "persistence-change")
				} else {
					indicators = append(indicators, "temporary-file-change")
				}
			}
		}
		indicators = unique(indicators)
		if len(indicators) == 0 {
			continue
		}
		host := contracts.HostObservation{Type: "file", Subject: file.Path, Path: file.Path, SHA256: file.SHA256, Indicators: indicators}
		events = append(events, signalEvent(sensorID, current.ObservedAt, host))
	}
	for _, memory := range current.Memory {
		indicators := []string{}
		if strings.Contains(memory.Protection, "w") && strings.Contains(memory.Protection, "x") {
			indicators = append(indicators, "writable-executable-memory")
		}
		if strings.Contains(memory.Path, "(deleted)") {
			indicators = append(indicators, "deleted-executable-mapping")
		}
		if len(indicators) == 0 {
			continue
		}
		host := contracts.HostObservation{Type: "memory", Subject: firstNonEmpty(memory.Path, memory.Executable, fmt.Sprintf("pid %d", memory.PID)), PID: memory.PID, Executable: memory.Executable, Path: memory.Path, Indicators: indicators}
		events = append(events, signalEvent(sensorID, current.ObservedAt, host))
	}
	return events
}

func coverageEvent(sensorID string, snapshot Snapshot) contracts.Event {
	state := "running"
	if snapshot.PartialReason != "" {
		state = "partial"
	}
	if snapshot.PartialReason != "" && len(snapshot.Processes) == 0 && len(snapshot.Files) == 0 && snapshot.MemoryRegions == 0 {
		state = "unavailable"
	}
	host := &contracts.HostObservation{Type: "coverage", Subject: state, Coverage: snapshot.Coverage, ProcessesSeen: len(snapshot.Processes), FilesSeen: len(snapshot.Files), MemoryRegions: snapshot.MemoryRegions, Indicators: []string{}}
	return event(sensorID, snapshot.ObservedAt, host, "Host inspection completed with bounded metadata collection", 1)
}

func signalEvent(sensorID string, observedAt time.Time, host contracts.HostObservation) contracts.Event {
	return event(sensorID, observedAt, &host, "Host behavior matched: "+strings.Join(host.Indicators, ", "), 0.9)
}

func event(sensorID string, observedAt time.Time, host *contracts.HostObservation, summary string, confidence float64) contracts.Event {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d|%d|%s|%s", sensorID, host.Type, host.Subject, host.PID, host.UID, strings.Join(host.Indicators, ","), observedAt.Truncate(time.Second).Format(time.RFC3339))))
	id := hex.EncodeToString(digest[:16])
	return contracts.Event{SchemaVersion: contracts.SchemaVersion, EventID: "evt-host-" + id, IdempotencyKey: sensorID + ":host:" + id, SensorID: sensorID, Kind: contracts.EventHostObservation, ObservedAt: observedAt, Observation: "host-intelligence/v1", Host: host, Evidence: []contracts.Evidence{{ID: "evidence-host-" + id, Source: "host-intelligence", Summary: summary, Confidence: confidence}}, Metadata: map[string]any{"content_retained": false, "process_arguments_retained": false}}
}

func collectProcesses(ctx context.Context, maximum int) ([]Process, error) {
	command := exec.CommandContext(ctx, "ps", "-axo", "pid=,ppid=,uid=,user=,comm=")
	output, err := boundedOutput(command, 8<<20)
	if err != nil {
		return nil, fmt.Errorf("inspect processes: %w", err)
	}
	return parseProcesses(string(output), maximum), nil
}

func parseProcesses(output string, maximum int) []Process {
	result := make([]Process, 0, min(maximum, 512))
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() && len(result) < maximum {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		pid, pidErr := strconv.Atoi(fields[0])
		parentPID, parentErr := strconv.Atoi(fields[1])
		uid, uidErr := strconv.Atoi(fields[2])
		if pidErr != nil || parentErr != nil || uidErr != nil || pid < 1 || parentPID < 0 || uid < 0 {
			continue
		}
		result = append(result, Process{PID: pid, ParentPID: parentPID, UID: uid, Username: fields[3], Executable: strings.Join(fields[4:], " ")})
	}
	return result
}

func collectFiles(ctx context.Context, options Options) ([]FileArtifact, error) {
	options = normalizedOptions(options)
	result := make([]FileArtifact, 0, min(options.MaxFiles, 512))
	var failures []error
	partialReasons := []string{}
	entriesInspected := 0
	paths := options.WatchPaths
	if len(paths) == 0 {
		var discoveryErr error
		paths, entriesInspected, discoveryErr = defaultWatchPaths(ctx, options.MaxFilesystemEntries)
		if discoveryErr != nil {
			if ctx.Err() != nil || strings.Contains(discoveryErr.Error(), "budget reached") {
				partialReasons = append(partialReasons, discoveryErr.Error())
			} else {
				failures = append(failures, discoveryErr)
			}
		}
	}
	hashBytes := int64(0)
	stop := false
	for _, root := range paths {
		if stop {
			break
		}
		if err := ctx.Err(); err != nil {
			partialReasons = append(partialReasons, contextPartialReason(err).Error())
			break
		}
		root = filepath.Clean(root)
		inspected, err := walkDirectoryBounded(ctx, root, options.MaxFilesystemEntries-entriesInspected, func(path string, entry fs.DirEntry, depth int) error {
			if err := ctx.Err(); err != nil {
				partialReasons = append(partialReasons, contextPartialReason(err).Error())
				stop = true
				return fs.SkipAll
			}
			if len(result) >= options.MaxFiles {
				partialReasons = append(partialReasons, "filesystem artifact budget reached")
				stop = true
				return fs.SkipAll
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if entry.IsDir() {
				if depth >= 4 {
					return fs.SkipDir
				}
				return nil
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			artifact := FileArtifact{Path: path, Mode: info.Mode(), Size: info.Size(), ModTime: info.ModTime().UTC()}
			if !isPersistencePath(path) && !relevantTemporaryArtifact(artifact) {
				return nil
			}
			if shouldHash(artifact) && artifact.Size <= options.HashMaxBytes {
				remaining := options.MaxTotalHashBytes - hashBytes
				if artifact.Size > remaining {
					partialReasons = append(partialReasons, "filesystem hash-byte budget reached")
				} else {
					digest, read, hashErr := hashFileContext(ctx, path, min(options.HashMaxBytes, remaining))
					hashBytes += read
					if hashErr == nil {
						artifact.SHA256 = digest
					} else if ctx.Err() != nil {
						partialReasons = append(partialReasons, contextPartialReason(ctx.Err()).Error())
						stop = true
					} else if read >= remaining {
						partialReasons = append(partialReasons, "filesystem hash-byte budget reached")
					}
				}
			}
			result = append(result, artifact)
			return nil
		})
		entriesInspected += inspected
		if errors.Is(err, errFilesystemEntryBudget) {
			partialReasons = append(partialReasons, err.Error())
			stop = true
			err = nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failures = append(failures, fmt.Errorf("inspect %s: %w", root, err))
		}
		if len(result) >= options.MaxFiles {
			partialReasons = append(partialReasons, "filesystem artifact budget reached")
			break
		}
	}
	if len(partialReasons) > 0 {
		failures = append(failures, errors.New(strings.Join(unique(partialReasons), "; ")))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, errors.Join(failures...)
}

var errFilesystemEntryBudget = errors.New("filesystem entry budget reached")

// walkDirectoryBounded streams directory entries in small batches so a single
// unusually large directory cannot bypass the global entry budget.
func walkDirectoryBounded(ctx context.Context, root string, maximumEntries int, visit func(string, fs.DirEntry, int) error) (int, error) {
	if maximumEntries <= 0 {
		return 0, errFilesystemEntryBudget
	}
	inspected := 1
	info, err := os.Lstat(root)
	if err != nil {
		return inspected, err
	}
	var walk func(string, fs.DirEntry, int) error
	walk = func(path string, entry fs.DirEntry, depth int) error {
		if err := ctx.Err(); err != nil {
			return contextPartialReason(err)
		}
		if err := visit(path, entry, depth); err != nil {
			if errors.Is(err, fs.SkipDir) && entry.IsDir() {
				return nil
			}
			return err
		}
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		directory, err := os.Open(path)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return nil
			}
			return err
		}
		defer directory.Close()
		for {
			if err := ctx.Err(); err != nil {
				return contextPartialReason(err)
			}
			if inspected >= maximumEntries {
				return errFilesystemEntryBudget
			}
			entries, readErr := directory.ReadDir(min(64, maximumEntries-inspected))
			for _, child := range entries {
				if inspected >= maximumEntries {
					return errFilesystemEntryBudget
				}
				inspected++
				if err := walk(filepath.Join(path, child.Name()), child, depth+1); err != nil {
					return err
				}
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if readErr != nil {
				if errors.Is(readErr, fs.ErrPermission) {
					return nil
				}
				return readErr
			}
		}
	}
	err = walk(root, fs.FileInfoToDirEntry(info), 0)
	if errors.Is(err, fs.SkipAll) {
		err = nil
	}
	return inspected, err
}

func collectLinuxMemory(ctx context.Context, processes []Process, options Options) ([]MemoryArtifact, int, error) {
	return collectLinuxMemoryFrom(ctx, "/proc", processes, options)
}

func collectLinuxMemoryFrom(ctx context.Context, procRoot string, processes []Process, options Options) ([]MemoryArtifact, int, error) {
	options = normalizedOptions(options)
	result := []MemoryArtifact{}
	regions := 0
	processAttempts := 0
	bytesRead := int64(0)
	partialReasons := []string{}
	for index, process := range processes {
		if err := ctx.Err(); err != nil {
			partialReasons = append(partialReasons, contextPartialReason(err).Error())
			break
		}
		if processAttempts >= options.MaxMemoryProcesses {
			if index < len(processes) {
				partialReasons = append(partialReasons, "linux memory process-attempt budget reached")
			}
			break
		}
		remaining := options.MaxMemoryBytes - bytesRead
		if remaining <= 0 {
			partialReasons = append(partialReasons, "linux memory byte budget reached")
			break
		}
		processAttempts++
		file, err := os.Open(filepath.Join(procRoot, strconv.Itoa(process.PID), "maps"))
		if err != nil {
			continue
		}
		data, exhausted, readErr := readBoundedContext(ctx, file, remaining)
		_ = file.Close()
		bytesRead += int64(len(data))
		if readErr != nil {
			if ctx.Err() != nil {
				partialReasons = append(partialReasons, contextPartialReason(ctx.Err()).Error())
				break
			}
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			if err := ctx.Err(); err != nil {
				partialReasons = append(partialReasons, contextPartialReason(err).Error())
				break
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 2 {
				continue
			}
			if regions >= options.MaxMemoryRegions {
				partialReasons = append(partialReasons, "memory region budget reached")
				break
			}
			protection := fields[1]
			regions++
			path := ""
			if len(fields) >= 6 {
				path = strings.Join(fields[5:], " ")
			}
			if (strings.Contains(protection, "w") && strings.Contains(protection, "x")) || strings.Contains(path, "(deleted)") {
				result = append(result, MemoryArtifact{PID: process.PID, Executable: process.Executable, Path: path, Protection: protection})
			}
			if len(result) >= 4096 {
				partialReasons = append(partialReasons, "memory artifact budget reached")
				break
			}
		}
		if scanner.Err() != nil {
			partialReasons = append(partialReasons, "linux memory map parse budget reached")
		}
		if exhausted {
			partialReasons = append(partialReasons, "linux memory byte budget reached")
		}
		if len(result) >= 4096 || regions >= options.MaxMemoryRegions || exhausted || ctx.Err() != nil {
			break
		}
	}
	if len(partialReasons) > 0 {
		return result, regions, errors.New(strings.Join(unique(partialReasons), "; "))
	}
	return result, regions, nil
}

type darwinMemoryRunner func(context.Context, Process, int64) ([]byte, error)

func collectDarwinMemory(ctx context.Context, processes []Process, options Options) ([]MemoryArtifact, int, error) {
	return collectDarwinMemoryWithRunner(ctx, processes, options, runDarwinVMMap)
}

func collectDarwinMemoryWithRunner(ctx context.Context, processes []Process, options Options, runner darwinMemoryRunner) ([]MemoryArtifact, int, error) {
	options = normalizedOptions(options)
	candidates := append([]Process(nil), processes...)
	sort.SliceStable(candidates, func(i, j int) bool {
		leftRisk, rightRisk := len(processIndicators(candidates[i])) > 0, len(processIndicators(candidates[j])) > 0
		if leftRisk != rightRisk {
			return leftRisk
		}
		leftUser, rightUser := isUserWritablePath(candidates[i].Executable), isUserWritablePath(candidates[j].Executable)
		if leftUser != rightUser {
			return leftUser
		}
		return candidates[i].PID < candidates[j].PID
	})
	result := []MemoryArtifact{}
	regions := 0
	attempts := 0
	outputBytes := int64(0)
	var failures []error
	partialReasons := []string{}
	for _, process := range candidates {
		if err := ctx.Err(); err != nil {
			partialReasons = append(partialReasons, contextPartialReason(err).Error())
			break
		}
		if len(processIndicators(process)) == 0 && !isUserWritablePath(process.Executable) {
			continue
		}
		if attempts >= options.MaxDarwinVMMapAttempts {
			partialReasons = append(partialReasons, "darwin vmmap attempt budget reached")
			break
		}
		remainingOutput := options.MaxDarwinVMMapOutputBytes - outputBytes
		if remainingOutput <= 0 {
			partialReasons = append(partialReasons, "darwin vmmap output budget reached")
			break
		}
		attempts++
		inspectContext, cancel := context.WithTimeout(ctx, options.MemoryProcessTimeout)
		output, err := runner(inspectContext, process, remainingOutput)
		processContextErr := inspectContext.Err()
		cancel()
		if int64(len(output)) > remainingOutput {
			output = output[:remainingOutput]
			partialReasons = append(partialReasons, "darwin vmmap output budget reached")
		}
		outputBytes += int64(len(output))
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect memory for pid %d: %w", process.PID, err))
			if processContextErr != nil {
				partialReasons = append(partialReasons, "darwin vmmap process deadline reached")
			}
			if strings.Contains(err.Error(), "output limit") {
				partialReasons = append(partialReasons, "darwin vmmap output budget reached")
			}
			continue
		}
		remainingRegions := options.MaxMemoryRegions - regions
		if remainingRegions <= 0 {
			partialReasons = append(partialReasons, "memory region budget reached")
			break
		}
		remainingArtifacts := 4096 - len(result)
		if remainingArtifacts <= 0 {
			partialReasons = append(partialReasons, "memory artifact budget reached")
			break
		}
		artifacts, count, parseErr := parseDarwinMemoryBounded(ctx, string(output), process, remainingRegions, remainingArtifacts)
		regions += count
		result = append(result, artifacts...)
		if parseErr != nil {
			partialReasons = append(partialReasons, parseErr.Error())
			break
		}
	}
	if ctx.Err() != nil {
		partialReasons = append(partialReasons, contextPartialReason(ctx.Err()).Error())
	}
	if len(partialReasons) > 0 {
		failures = append(failures, errors.New(strings.Join(unique(partialReasons), "; ")))
	}
	return result, regions, errors.Join(failures...)
}

func runDarwinVMMap(ctx context.Context, process Process, maximum int64) ([]byte, error) {
	// #nosec G204 -- PID is an integer read from the bounded local process table; no shell is used.
	command := exec.CommandContext(ctx, "vmmap", "-w", "-interleaved", strconv.Itoa(process.PID))
	return boundedOutput(command, maximum)
}

func parseDarwinMemory(output string, process Process) ([]MemoryArtifact, int) {
	artifacts, regions, _ := parseDarwinMemoryBounded(context.Background(), output, process, maxInt(), maxInt())
	return artifacts, regions
}

func parseDarwinMemoryBounded(ctx context.Context, output string, process Process, maximumRegions, maximumArtifacts int) ([]MemoryArtifact, int, error) {
	result := []MemoryArtifact{}
	regions := 0
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return result, regions, contextPartialReason(err)
		}
		line := scanner.Text()
		fields := strings.Fields(line)
		protection := ""
		for _, field := range fields {
			if len(field) == 7 && field[3] == '/' && validProtection(field[:3]) && validProtection(field[4:]) {
				protection = field[:3]
				break
			}
		}
		if protection == "" {
			continue
		}
		if regions >= maximumRegions {
			return result, regions, errors.New("memory region budget reached")
		}
		regions++
		if !(strings.Contains(protection, "w") && strings.Contains(protection, "x")) && !strings.Contains(line, "(deleted)") {
			continue
		}
		region := strings.TrimSpace(line)
		if index := strings.Index(region, "  "); index > 0 {
			region = region[:index]
		}
		if expectedWritableExecutableRegion(region) && !strings.Contains(line, "(deleted)") {
			continue
		}
		path := region
		if index := strings.LastIndex(line, " /"); index >= 0 {
			path = strings.TrimSpace(line[index+1:])
		}
		if len(result) >= maximumArtifacts {
			return result, regions, errors.New("memory artifact budget reached")
		}
		result = append(result, MemoryArtifact{PID: process.PID, Executable: process.Executable, Path: path, Protection: protection})
	}
	if err := scanner.Err(); err != nil {
		return result, regions, fmt.Errorf("parse darwin memory map: %w", err)
	}
	return result, regions, nil
}

func expectedWritableExecutableRegion(region string) bool {
	upper := strings.ToUpper(region)
	return strings.Contains(upper, "JIT") || strings.Contains(upper, "WEBASSEMBLY") || strings.Contains(upper, "MALLOC") || strings.Contains(upper, "STACK")
}

func validProtection(value string) bool {
	if len(value) != 3 {
		return false
	}
	for index, character := range value {
		allowed := "-"
		switch index {
		case 0:
			allowed += "r"
		case 1:
			allowed += "w"
		case 2:
			allowed += "x"
		}
		if !strings.ContainsRune(allowed, character) {
			return false
		}
	}
	return true
}

func processIndicators(process Process) []string {
	path := filepath.Clean(process.Executable)
	result := []string{}
	if isTemporaryPath(path) {
		result = append(result, "temporary-path-execution")
	}
	if process.UID == 0 && isUserWritablePath(path) {
		result = append(result, "privileged-user-writable-exec")
	}
	if strings.HasPrefix(filepath.Base(path), ".") && !strings.HasPrefix(path, "/System/Library/") {
		result = append(result, "hidden-executable")
	}
	if mimicsSystemBinary(path) {
		result = append(result, "system-binary-name-mismatch")
	}
	if strings.Contains(strings.ToLower(path), "(deleted)") {
		result = append(result, "deleted-executable")
	}
	return unique(result)
}

func fileIndicators(file FileArtifact) []string {
	result := []string{}
	if file.Mode&os.ModeSetuid != 0 || file.Mode&os.ModeSetgid != 0 {
		result = append(result, "setid-executable")
	}
	if file.Mode.Perm()&0o002 != 0 && file.Mode.Perm()&0o111 != 0 {
		result = append(result, "world-writable-executable")
	}
	if file.Mode.Perm()&0o111 != 0 && isTemporaryPath(file.Path) {
		result = append(result, "temporary-path-executable")
	}
	if file.Mode.Perm()&0o111 != 0 && strings.HasPrefix(filepath.Base(file.Path), ".") {
		result = append(result, "hidden-executable-file")
	}
	return unique(result)
}

func defaultWatchPaths(ctx context.Context, maximumEntries int) ([]string, int, error) {
	paths := []string{}
	entries := 0
	var failures []error
	if runtime.GOOS == "darwin" {
		paths = append(paths, "/Library/LaunchAgents", "/Library/LaunchDaemons")
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, "Library", "LaunchAgents"))
		}
		userPaths, inspected, err := userPersistencePaths(ctx, "/Users", filepath.Join("Library", "LaunchAgents"), maximumEntries-entries)
		paths = append(paths, userPaths...)
		entries += inspected
		if err != nil {
			failures = append(failures, err)
		}
	}
	if runtime.GOOS == "linux" {
		paths = append(paths, "/etc/systemd/system", "/etc/cron.d", "/var/spool/cron")
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, ".config", "autostart"))
		}
		userPaths, inspected, err := userPersistencePaths(ctx, "/home", filepath.Join(".config", "autostart"), maximumEntries-entries)
		paths = append(paths, userPaths...)
		entries += inspected
		if err != nil {
			failures = append(failures, err)
		}
	}
	paths = append(paths, os.TempDir(), "/tmp", "/var/tmp")
	return unique(paths), entries, errors.Join(failures...)
}

func userPersistencePaths(ctx context.Context, root, suffix string, maximumEntries int) ([]string, int, error) {
	if maximumEntries <= 0 {
		return nil, 0, errors.New("filesystem entry budget reached")
	}
	directory, err := os.Open(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	defer directory.Close()
	paths := []string{}
	inspected := 0
	for inspected < maximumEntries {
		if err := ctx.Err(); err != nil {
			return paths, inspected, contextPartialReason(err)
		}
		batchSize := min(64, maximumEntries-inspected)
		entries, readErr := directory.ReadDir(batchSize)
		for _, entry := range entries {
			inspected++
			if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			paths = append(paths, filepath.Join(root, entry.Name(), suffix))
		}
		if errors.Is(readErr, io.EOF) {
			sort.Strings(paths)
			return paths, inspected, nil
		}
		if readErr != nil {
			return paths, inspected, readErr
		}
	}
	sort.Strings(paths)
	return paths, inspected, errors.New("filesystem entry budget reached")
}

func relevantTemporaryArtifact(file FileArtifact) bool {
	if !isTemporaryPath(file.Path) {
		return false
	}
	if file.Mode.Perm()&0o111 != 0 || file.Mode&os.ModeSetuid != 0 || file.Mode&os.ModeSetgid != 0 || strings.HasPrefix(filepath.Base(file.Path), ".") {
		return true
	}
	switch strings.ToLower(filepath.Ext(file.Path)) {
	case ".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".js", ".dylib", ".so", ".bin":
		return true
	default:
		return false
	}
}

func isPersistencePath(path string) bool {
	lower := strings.ToLower(filepath.Clean(path))
	return strings.Contains(lower, "/launchagents/") || strings.Contains(lower, "/launchdaemons/") || strings.Contains(lower, "/systemd/system/") || strings.Contains(lower, "/cron.d/") || strings.Contains(lower, "/.config/autostart/") || strings.Contains(lower, "/spool/cron/")
}

func isTemporaryPath(path string) bool {
	clean := filepath.Clean(path)
	return clean == "/tmp" || strings.HasPrefix(clean, "/tmp/") || clean == "/var/tmp" || strings.HasPrefix(clean, "/var/tmp/") || strings.HasPrefix(clean, "/private/tmp/") || strings.HasPrefix(clean, "/private/var/folders/")
}

func isUserWritablePath(path string) bool {
	clean := filepath.Clean(path)
	return isTemporaryPath(clean) || strings.HasPrefix(clean, "/Users/") || strings.HasPrefix(clean, "/home/")
}

func mimicsSystemBinary(path string) bool {
	name := strings.TrimPrefix(strings.ToLower(filepath.Base(path)), ".")
	known := map[string]bool{"launchd": true, "kernel_task": true, "sshd": true, "cron": true, "systemd": true, "syslogd": true, "securityd": true, "update": true}
	if !known[name] {
		return false
	}
	trusted := []string{"/System/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/Library/Apple/", "/lib/systemd/"}
	for _, prefix := range trusted {
		if strings.HasPrefix(path, prefix) {
			return false
		}
	}
	return true
}

func shouldHash(file FileArtifact) bool {
	return file.Mode.Perm()&0o111 != 0 || isPersistencePath(file.Path)
}

func hashFileContext(ctx context.Context, path string, maximum int64) (string, int64, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	written := int64(0)
	buffer := make([]byte, 32<<10)
	for written < maximum {
		if err := ctx.Err(); err != nil {
			return "", written, contextPartialReason(err)
		}
		remaining := maximum - written
		chunk := buffer
		if int64(len(chunk)) > remaining {
			chunk = chunk[:remaining]
		}
		count, readErr := file.Read(chunk)
		if count > 0 {
			_, _ = hash.Write(chunk[:count])
			written += int64(count)
		}
		if errors.Is(readErr, io.EOF) {
			return hex.EncodeToString(hash.Sum(nil)), written, nil
		}
		if readErr != nil {
			return "", written, readErr
		}
		if count == 0 {
			return "", written, io.ErrNoProgress
		}
	}
	info, err := file.Stat()
	if err != nil {
		return "", written, err
	}
	if info.Size() > written {
		return "", written, errors.New("file exceeds hashing limit")
	}
	return hex.EncodeToString(hash.Sum(nil)), written, nil
}

func readBoundedContext(ctx context.Context, reader io.Reader, maximum int64) ([]byte, bool, error) {
	if maximum <= 0 {
		return nil, true, nil
	}
	capacity := maximum
	if capacity > 64<<10 {
		capacity = 64 << 10
	}
	data := make([]byte, 0, int(capacity))
	buffer := make([]byte, 32<<10)
	for int64(len(data)) < maximum {
		if err := ctx.Err(); err != nil {
			return data, false, contextPartialReason(err)
		}
		remaining := maximum - int64(len(data))
		chunk := buffer
		if int64(len(chunk)) > remaining {
			chunk = chunk[:remaining]
		}
		count, err := reader.Read(chunk)
		if count > 0 {
			data = append(data, chunk[:count]...)
		}
		if errors.Is(err, io.EOF) {
			return data, false, nil
		}
		if err != nil {
			return data, false, err
		}
		if count == 0 {
			return data, false, io.ErrNoProgress
		}
	}
	return data, true, nil
}

func boundedOutput(command *exec.Cmd, maximum int64) ([]byte, error) {
	if maximum < 0 {
		return nil, errors.New("command output limit must be non-negative")
	}
	pipe, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(pipe, maximum+1))
	if int64(len(data)) > maximum {
		killErr := command.Process.Kill()
		_ = command.Wait()
		if errors.Is(killErr, os.ErrProcessDone) {
			killErr = nil
		}
		return data[:maximum], errors.Join(errors.New("command output limit reached"), readErr, killErr)
	}
	waitErr := command.Wait()
	return data, errors.Join(readErr, waitErr)
}

func normalizedOptions(options Options) Options {
	if options.MaxProcesses < 1 {
		options.MaxProcesses = 4096
	}
	if options.MaxFiles < 1 {
		options.MaxFiles = 4096
	}
	if options.HashMaxBytes < 0 {
		options.HashMaxBytes = 0
	}
	if options.MaxFilesystemEntries < 1 {
		options.MaxFilesystemEntries = defaultFilesystemEntries
	} else if options.MaxFilesystemEntries > hardMaxFilesystemEntries {
		options.MaxFilesystemEntries = hardMaxFilesystemEntries
	}
	if options.MaxTotalHashBytes < 1 {
		options.MaxTotalHashBytes = defaultTotalHashBytes
	} else if options.MaxTotalHashBytes > hardMaxTotalHashBytes {
		options.MaxTotalHashBytes = hardMaxTotalHashBytes
	}
	if options.MaxMemoryProcesses < 1 {
		options.MaxMemoryProcesses = defaultMemoryProcesses
	} else if options.MaxMemoryProcesses > hardMaxMemoryProcesses {
		options.MaxMemoryProcesses = hardMaxMemoryProcesses
	}
	if options.MaxMemoryRegions < 1 {
		options.MaxMemoryRegions = defaultMemoryRegions
	} else if options.MaxMemoryRegions > hardMaxMemoryRegions {
		options.MaxMemoryRegions = hardMaxMemoryRegions
	}
	if options.MaxMemoryBytes < 1 {
		options.MaxMemoryBytes = defaultMemoryBytes
	} else if options.MaxMemoryBytes > hardMaxMemoryBytes {
		options.MaxMemoryBytes = hardMaxMemoryBytes
	}
	if options.MaxDarwinVMMapAttempts < 1 {
		options.MaxDarwinVMMapAttempts = defaultDarwinVMMapAttempts
	} else if options.MaxDarwinVMMapAttempts > hardMaxDarwinVMMapAttempts {
		options.MaxDarwinVMMapAttempts = hardMaxDarwinVMMapAttempts
	}
	if options.MaxDarwinVMMapOutputBytes < 1 {
		options.MaxDarwinVMMapOutputBytes = defaultDarwinVMMapOutputBytes
	} else if options.MaxDarwinVMMapOutputBytes > hardMaxDarwinVMMapOutputBytes {
		options.MaxDarwinVMMapOutputBytes = hardMaxDarwinVMMapOutputBytes
	}
	if options.InspectionTimeout <= 0 {
		options.InspectionTimeout = defaultInspectionTimeout
	} else if options.InspectionTimeout > hardMaxInspectionTimeout {
		options.InspectionTimeout = hardMaxInspectionTimeout
	}
	if options.MemoryProcessTimeout <= 0 {
		options.MemoryProcessTimeout = defaultMemoryProcessTimeout
	} else if options.MemoryProcessTimeout > hardMaxMemoryProcessTimeout {
		options.MemoryProcessTimeout = hardMaxMemoryProcessTimeout
	}
	return options
}

func contextPartialReason(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("host inspection deadline reached")
	}
	return errors.New("host inspection canceled")
}

func maxInt() int {
	return int(^uint(0) >> 1)
}

func unique(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "unknown"
}
