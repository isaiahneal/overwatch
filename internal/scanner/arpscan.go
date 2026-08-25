package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/isaiahneal/overwatch/internal/discovery"
)

const (
	maxARPScanOutput      = 4 << 20
	maxARPScanTargets     = 4096
	maxARPScanRuntime     = 5 * time.Minute
	maxARPScanVersionLine = 512
)

var (
	ErrARPScanUnavailable   = errors.New("arp-scan is unavailable")
	ErrARPScanInappropriate = errors.New("arp-scan is inappropriate for this scan")

	defaultARPScanCandidates = []string{
		"/opt/homebrew/bin/arp-scan",
		"/usr/local/bin/arp-scan",
		"/usr/local/sbin/arp-scan",
		"/opt/local/bin/arp-scan",
		"/usr/bin/arp-scan",
		"/usr/sbin/arp-scan",
	}
)

// ARPScan is an optional, bounded link-layer discovery backend. The attachment
// resolver is injectable for deterministic tests; production callers should
// leave it nil so the local operating-system interface table is used.
type ARPScan struct {
	Executable       string
	Scope            *discovery.ScopeValidator
	DirectlyAttached func([]netip.Addr) (string, bool)
}

var _ Backend = ARPScan{}

func (ARPScan) Name() string { return "arp-scan" }

func (backend ARPScan) Version(parent context.Context) (string, error) {
	executable, err := resolveARPScanExecutable(backend.Executable)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "--version")
	prepareCommand(command)
	stdout := &fixedBuffer{maximum: maxARPScanVersionLine + 1}
	stderr := &fixedBuffer{maximum: maxStderr}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("arp-scan version: %w", ctx.Err())
		}
		return "", fmt.Errorf("arp-scan version: %w: %s", err, boundedText(stderr.String(), maxARPScanVersionLine))
	}
	line, _, _ := strings.Cut(strings.TrimSpace(stdout.String()), "\n")
	line = boundedText(line, maxARPScanVersionLine)
	if line == "" {
		return "", errors.New("arp-scan version returned no output")
	}
	return line, nil
}

// Preflight validates eligibility, authorization, attachment, and executable
// resolution without transmitting discovery packets.
func (backend ARPScan) Preflight(targets []netip.Addr, profile Profile) error {
	_, err := backend.scanPlan(targets, profile)
	return err
}

type arpScanPlan struct {
	executable    string
	interfaceName string
}

func (backend ARPScan) scanPlan(targets []netip.Addr, profile Profile) (arpScanPlan, error) {
	if backend.Scope == nil {
		return arpScanPlan{}, errors.New("scope validator is required")
	}
	if err := profile.Validate(); err != nil {
		return arpScanPlan{}, err
	}
	if len(targets) == 0 {
		return arpScanPlan{}, errors.New("at least one target is required")
	}
	if len(targets) > maxARPScanTargets {
		return arpScanPlan{}, fmt.Errorf("arp-scan target count exceeds maximum of %d", maxARPScanTargets)
	}
	for _, target := range targets {
		if err := backend.Scope.ValidateAddress(target); err != nil {
			return arpScanPlan{}, fmt.Errorf("target %s rejected immediately before execution: %w", target, err)
		}
	}
	if profile.Name != "fast" || profile.ServiceDetection || profile.Thorough {
		return arpScanPlan{}, fmt.Errorf("%w: profile %q requires Nmap", ErrARPScanInappropriate, profile.Name)
	}
	if !allIPv4(targets) {
		return arpScanPlan{}, fmt.Errorf("%w: ARP discovery requires IPv4 targets", ErrARPScanInappropriate)
	}
	attachmentResolver := backend.DirectlyAttached
	if attachmentResolver == nil {
		attachmentResolver = discovery.DirectlyAttachedIPv4
	}
	interfaceName, ok := attachmentResolver(targets)
	if !ok {
		return arpScanPlan{}, fmt.Errorf("%w: targets are not IPv4 addresses on one directly attached network", ErrARPScanInappropriate)
	}
	if err := validateInterfaceName(interfaceName); err != nil {
		return arpScanPlan{}, fmt.Errorf("%w: %v", ErrARPScanInappropriate, err)
	}
	executable, err := resolveARPScanExecutable(backend.Executable)
	if err != nil {
		return arpScanPlan{}, err
	}
	return arpScanPlan{executable: executable, interfaceName: interfaceName}, nil
}

func (backend ARPScan) Scan(parent context.Context, targets []netip.Addr, profile Profile) ([]BatchResult, error) {
	plan, err := backend.scanPlan(targets, profile)
	if err != nil {
		return nil, err
	}
	runtimeLimit := min(profile.Timeout, maxARPScanRuntime)
	ctx, cancel := context.WithTimeout(parent, runtimeLimit)
	defer cancel()
	results := make([]BatchResult, 0, (len(targets)+profile.BatchSize-1)/profile.BatchSize)
	for start := 0; start < len(targets); start += profile.BatchSize {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		end := min(start+profile.BatchSize, len(targets))
		result, availabilityErr := backend.runBatch(ctx, plan.executable, plan.interfaceName, len(results), targets[start:end])
		results = append(results, result)
		if availabilityErr != nil {
			return results, availabilityErr
		}
		if ctx.Err() != nil {
			break
		}
	}
	return results, nil
}

func (backend ARPScan) runBatch(ctx context.Context, executable, interfaceName string, number int, targets []netip.Addr) (BatchResult, error) {
	started := time.Now()
	result := BatchResult{Number: number, ExitStatus: -1, Targets: formatTargets(targets)}
	for _, target := range targets {
		if err := backend.Scope.ValidateAddress(target); err != nil {
			result.Error = fmt.Sprintf("target %s failed execution-time scope validation: %v", target, err)
			result.Runtime = time.Since(started)
			return result, nil
		}
	}
	// #nosec G204 -- executable, interface, and every target are independently validated; no shell or arbitrary flags are accepted.
	command := exec.CommandContext(ctx, executable, arpScanArguments(interfaceName, result.Targets)...)
	prepareCommand(command)
	stdout := &fixedBuffer{maximum: maxARPScanOutput}
	stderr := &fixedBuffer{maximum: maxStderr}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	result.Runtime = time.Since(started)
	if command.ProcessState != nil {
		result.ExitStatus = command.ProcessState.ExitCode()
	}
	if warning := boundedText(stderr.String(), maxStderr); warning != "" {
		result.Warnings = append(result.Warnings, warning)
	}
	if err != nil {
		if ctx.Err() != nil {
			result.Error = ctx.Err().Error()
		} else {
			result.Error = err.Error()
		}
		if ctx.Err() == nil && arpScanRuntimeUnavailable(err, stderr.String()) {
			diagnostic := boundedText(stderr.String(), maxARPScanVersionLine)
			if diagnostic == "" {
				diagnostic = boundedText(err.Error(), maxARPScanVersionLine)
			}
			return result, fmt.Errorf("%w: %s", ErrARPScanUnavailable, diagnostic)
		}
		return result, nil
	}
	hosts, err := parseARPScan(bytes.NewReader(stdout.Bytes()), targets)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	result.Hosts = hosts
	return result, nil
}

func arpScanArguments(interfaceName string, targets []string) []string {
	args := []string{"--plain", "--numeric", "--retry=2", "--timeout=500", "--interface=" + interfaceName}
	return append(args, targets...)
}

func parseARPScan(reader io.Reader, targets []netip.Addr) ([]Host, error) {
	output, err := io.ReadAll(io.LimitReader(reader, maxARPScanOutput+1))
	if err != nil {
		return nil, fmt.Errorf("read arp-scan output: %w", err)
	}
	if len(output) > maxARPScanOutput {
		return nil, fmt.Errorf("arp-scan output exceeds %d-byte limit", maxARPScanOutput)
	}
	allowed := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if target.IsValid() && target.Is4() {
			allowed[target.String()] = struct{}{}
		}
	}
	byAddress := map[string]Host{}
	for _, rawLine := range strings.Split(strings.ToValidUTF8(string(output), ""), "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		if len(fields) < 2 {
			continue
		}
		address, err := netip.ParseAddr(fields[0])
		if err != nil || !address.Is4() {
			continue
		}
		addressText := address.String()
		if _, ok := allowed[addressText]; !ok {
			continue
		}
		mac, err := net.ParseMAC(fields[1])
		if err != nil || len(mac) != 6 {
			continue
		}
		host := byAddress[addressText]
		if len(host.Addresses) == 0 {
			host = Host{Addresses: []string{addressText}, Status: "up"}
		}
		host.MACAddresses = appendUnique(host.MACAddresses, strings.ToLower(mac.String()))
		if host.Vendor == "" && len(fields) > 2 {
			host.Vendor = boundedText(strings.Join(fields[2:], " "), 256)
		}
		byAddress[addressText] = host
	}
	hosts := make([]Host, 0, len(byAddress))
	for _, host := range byAddress {
		sort.Strings(host.MACAddresses)
		hosts = append(hosts, host)
	}
	sort.Slice(hosts, func(i, j int) bool {
		left := netip.MustParseAddr(hosts[i].Addresses[0])
		right := netip.MustParseAddr(hosts[j].Addresses[0])
		return left.Less(right)
	})
	return hosts, nil
}

func resolveARPScanExecutable(configured string) (string, error) {
	if configured != "" && configured != "arp-scan" {
		resolved, err := exec.LookPath(configured)
		if err != nil {
			return "", fmt.Errorf("%w: %q: %v", ErrARPScanUnavailable, configured, err)
		}
		return validateARPScanExecutable(resolved)
	}
	if resolved, err := exec.LookPath("arp-scan"); err == nil {
		return validateARPScanExecutable(resolved)
	}
	for _, candidate := range defaultARPScanCandidates {
		if resolved, err := validateARPScanExecutable(candidate); err == nil {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("%w: executable not found in PATH or known installation paths", ErrARPScanUnavailable)
}

func validateARPScanExecutable(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%w: resolve executable path: %v", ErrARPScanUnavailable, err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return "", fmt.Errorf("%w: inspect %q: %v", ErrARPScanUnavailable, absolute, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("%w: %q is not an executable regular file", ErrARPScanUnavailable, absolute)
	}
	return absolute, nil
}

func validateInterfaceName(name string) error {
	if name == "" || len(name) > 64 || strings.TrimSpace(name) != name || strings.ContainsAny(name, "\x00\r\n") {
		return errors.New("attached interface name is invalid")
	}
	return nil
}

func boundedText(value string, maximum int) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	return strings.TrimSpace(truncateUTF8(value, maximum))
}

func truncateUTF8(value string, maximum int) string {
	if len(value) <= maximum {
		return value
	}
	value = value[:maximum]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func arpScanRuntimeUnavailable(runErr error, stderr string) bool {
	var executableError *exec.Error
	var pathError *os.PathError
	if errors.As(runErr, &executableError) || errors.As(runErr, &pathError) {
		return true
	}
	diagnostic := strings.ToLower(stderr + " " + runErr.Error())
	for _, marker := range []string{"permission denied", "operation not permitted", "must be root", "requires root privileges", "pcap_activate"} {
		if strings.Contains(diagnostic, marker) {
			return true
		}
	}
	return false
}
