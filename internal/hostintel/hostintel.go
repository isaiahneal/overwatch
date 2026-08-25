package hostintel

import (
	"bufio"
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
	WatchPaths   []string
	MaxProcesses int
	MaxFiles     int
	HashMaxBytes int64
}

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
	snapshot := Snapshot{ObservedAt: time.Now().UTC(), Coverage: []string{"process metadata", "persistence paths", "temporary executable paths"}}
	processes, processErr := collectProcesses(ctx, options.MaxProcesses)
	snapshot.Processes = processes
	files, fileErr := collectFiles(options)
	snapshot.Files = files
	var memoryErr error
	if runtime.GOOS == "linux" {
		snapshot.Coverage = append(snapshot.Coverage, "executable memory mappings")
		snapshot.Memory, snapshot.MemoryRegions = collectLinuxMemory(processes)
	} else if runtime.GOOS == "darwin" && len(processes) > 0 {
		snapshot.Memory, snapshot.MemoryRegions, memoryErr = collectDarwinMemory(ctx, processes, 2)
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
	snapshot.PartialReason = strings.Join(failures, "; ")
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

func collectFiles(options Options) ([]FileArtifact, error) {
	paths := options.WatchPaths
	if len(paths) == 0 {
		paths = defaultWatchPaths()
	}
	result := make([]FileArtifact, 0, min(options.MaxFiles, 512))
	var failures []error
	for _, root := range paths {
		root = filepath.Clean(root)
		rootDepth := pathDepth(root)
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if len(result) >= options.MaxFiles {
				return fs.SkipAll
			}
			if walkErr != nil {
				if errors.Is(walkErr, fs.ErrPermission) {
					return nil
				}
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if entry.IsDir() {
				if path != root && pathDepth(path)-rootDepth >= 4 {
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
				artifact.SHA256, _ = hashFile(path, options.HashMaxBytes)
			}
			result = append(result, artifact)
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failures = append(failures, fmt.Errorf("inspect %s: %w", root, err))
		}
		if len(result) >= options.MaxFiles {
			break
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, errors.Join(failures...)
}

func collectLinuxMemory(processes []Process) ([]MemoryArtifact, int) {
	result := []MemoryArtifact{}
	regions := 0
	for _, process := range processes {
		file, err := os.Open(filepath.Join("/proc", strconv.Itoa(process.PID), "maps"))
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(io.LimitReader(file, 4<<20))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 2 {
				continue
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
				break
			}
		}
		_ = file.Close()
		if len(result) >= 4096 {
			break
		}
	}
	return result, regions
}

func collectDarwinMemory(ctx context.Context, processes []Process, maximum int) ([]MemoryArtifact, int, error) {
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
	inspected := 0
	var failures []error
	for _, process := range candidates {
		if inspected >= maximum {
			break
		}
		if len(processIndicators(process)) == 0 && !isUserWritablePath(process.Executable) {
			continue
		}
		inspectContext, cancel := context.WithTimeout(ctx, 5*time.Second)
		command := exec.CommandContext(inspectContext, "vmmap", "-w", "-interleaved", strconv.Itoa(process.PID))
		output, err := boundedOutput(command, 16<<20)
		cancel()
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect memory for pid %d: %w", process.PID, err))
			continue
		}
		artifacts, count := parseDarwinMemory(string(output), process)
		regions += count
		result = append(result, artifacts...)
		inspected++
	}
	if inspected == 0 && len(failures) > 0 {
		return result, regions, errors.Join(failures...)
	}
	return result, regions, nil
}

func parseDarwinMemory(output string, process Process) ([]MemoryArtifact, int) {
	result := []MemoryArtifact{}
	regions := 0
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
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
		result = append(result, MemoryArtifact{PID: process.PID, Executable: process.Executable, Path: path, Protection: protection})
	}
	return result, regions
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

func defaultWatchPaths() []string {
	paths := []string{}
	if runtime.GOOS == "darwin" {
		paths = append(paths, "/Library/LaunchAgents", "/Library/LaunchDaemons")
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, "Library", "LaunchAgents"))
		}
		paths = append(paths, userPersistencePaths("/Users", filepath.Join("Library", "LaunchAgents"))...)
	}
	if runtime.GOOS == "linux" {
		paths = append(paths, "/etc/systemd/system", "/etc/cron.d", "/var/spool/cron")
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, ".config", "autostart"))
		}
		paths = append(paths, userPersistencePaths("/home", filepath.Join(".config", "autostart"))...)
	}
	paths = append(paths, os.TempDir(), "/tmp", "/var/tmp")
	return unique(paths)
}

func userPersistencePaths(root, suffix string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	paths := []string{}
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		paths = append(paths, filepath.Join(root, entry.Name(), suffix))
	}
	return paths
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

func hashFile(path string, maximum int64) (string, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, maximum+1))
	if err != nil {
		return "", err
	}
	if written > maximum {
		return "", errors.New("file exceeds hashing limit")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func boundedOutput(command *exec.Cmd, maximum int64) ([]byte, error) {
	pipe, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(pipe, maximum+1))
	waitErr := command.Wait()
	if int64(len(data)) > maximum {
		return nil, errors.New("process inventory exceeded output limit")
	}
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
	return options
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

func pathDepth(path string) int {
	return len(strings.Split(filepath.Clean(path), string(filepath.Separator)))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return "unknown"
}
