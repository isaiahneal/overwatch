package scanner

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/internal/discovery"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const (
	maxXMLOutput = 16 << 20
	maxStderr    = 64 << 10
)

var defaultNmapCandidates = []string{
	"/opt/homebrew/bin/nmap",
	"/usr/local/bin/nmap",
	"/usr/bin/nmap",
}

type Profile struct {
	Name             string
	Timeout          time.Duration
	HostTimeout      time.Duration
	BatchSize        int
	ParallelBatches  int
	ServiceDetection bool
	Thorough         bool
}

func (p Profile) Validate() error {
	if p.Name != "fast" && p.Name != "routine" && p.Name != "thorough" && p.Name != "custom" {
		return errors.New("unknown scan profile")
	}
	if p.Timeout < time.Second || p.Timeout > 2*time.Hour || p.HostTimeout < time.Second || p.HostTimeout > 30*time.Minute {
		return errors.New("scan timeout is outside the safe range")
	}
	if p.BatchSize < 1 || p.BatchSize > 1024 || p.ParallelBatches < 1 || p.ParallelBatches > 8 {
		return errors.New("scan batch controls are outside the safe range")
	}
	return nil
}

type Host struct {
	Addresses    []string
	MACAddresses []string
	Hostnames    []string
	Status       string
	Vendor       string
	OS           string
	Services     []contracts.Service
}

type ParsedRun struct {
	ScannerVersion string
	Args           string
	Hosts          []Host
	Warnings       []string
}

type BatchResult struct {
	Number     int
	Targets    []string
	Hosts      []Host
	Warnings   []string
	Error      string
	ExitStatus int
	Runtime    time.Duration
}

type Runner struct {
	Executable string
	Scope      *discovery.ScopeValidator
}

type Backend interface {
	Name() string
	Version(context.Context) (string, error)
	Scan(context.Context, []netip.Addr, Profile) ([]BatchResult, error)
}

func (Runner) Name() string { return "nmap" }

func (runner Runner) Version(ctx context.Context) (string, error) {
	executable := resolveNmapExecutable(runner.Executable)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "--version")
	prepareCommand(command)
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("nmap version: %w", err)
	}
	line, _, _ := strings.Cut(string(output), "\n")
	return strings.TrimSpace(line), nil
}

func (runner Runner) Scan(ctx context.Context, targets []netip.Addr, profile Profile) ([]BatchResult, error) {
	if runner.Scope == nil {
		return nil, errors.New("scope validator is required")
	}
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	if err := validateNmapAddressFamily(targets); err != nil {
		return nil, err
	}
	for _, target := range targets {
		if err := runner.Scope.ValidateAddress(target); err != nil {
			return nil, fmt.Errorf("target %s rejected immediately before execution: %w", target, err)
		}
	}
	type job struct {
		number  int
		targets []netip.Addr
	}
	jobs := make([]job, 0, (len(targets)+profile.BatchSize-1)/profile.BatchSize)
	for start := 0; start < len(targets); start += profile.BatchSize {
		end := min(start+profile.BatchSize, len(targets))
		jobs = append(jobs, job{number: len(jobs), targets: append([]netip.Addr(nil), targets[start:end]...)})
	}
	results := make([]BatchResult, len(jobs))
	jobChannel := make(chan job, profile.ParallelBatches)
	var workers sync.WaitGroup
	workerCount := min(profile.ParallelBatches, len(jobs))
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for item := range jobChannel {
				results[item.number] = runner.runBatch(ctx, item.number, item.targets, profile)
			}
		}()
	}
	for _, item := range jobs {
		select {
		case jobChannel <- item:
		case <-ctx.Done():
			close(jobChannel)
			workers.Wait()
			return results, ctx.Err()
		}
	}
	close(jobChannel)
	workers.Wait()
	return results, nil
}

func (runner Runner) runBatch(parent context.Context, number int, targets []netip.Addr, profile Profile) BatchResult {
	started := time.Now()
	result := BatchResult{Number: number, ExitStatus: -1}
	for _, target := range targets {
		result.Targets = append(result.Targets, target.String())
		if err := runner.Scope.ValidateAddress(target); err != nil {
			result.Error = fmt.Sprintf("target %s failed execution-time scope validation: %v", target, err)
			return result
		}
	}
	ctx, cancel := context.WithTimeout(parent, profile.Timeout)
	defer cancel()
	args := arguments(profile, result.Targets, targets[0].Is6())
	executable := resolveNmapExecutable(runner.Executable)
	command := exec.CommandContext(ctx, executable, args...)
	prepareCommand(command)
	stdout := &fixedBuffer{maximum: maxXMLOutput}
	stderr := &fixedBuffer{maximum: maxStderr}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	result.Runtime = time.Since(started)
	if command.ProcessState != nil {
		result.ExitStatus = command.ProcessState.ExitCode()
	}
	if stderr.Len() > 0 {
		result.Warnings = append(result.Warnings, strings.TrimSpace(stderr.String()))
	}
	if err != nil {
		if ctx.Err() != nil {
			result.Error = ctx.Err().Error()
		} else {
			result.Error = err.Error()
		}
		return result
	}
	parsed, err := ParseXML(bytes.NewReader(stdout.Bytes()))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Hosts = parsed.Hosts
	result.Warnings = append(result.Warnings, parsed.Warnings...)
	return result
}

func resolveNmapExecutable(configured string) string {
	if configured == "" {
		configured = "nmap"
	}
	if executable, err := exec.LookPath(configured); err == nil {
		return executable
	}
	if configured != "nmap" {
		return configured
	}
	for _, candidate := range defaultNmapCandidates {
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate
		}
	}
	return configured
}

func arguments(profile Profile, targets []string, ipv6 bool) []string {
	args := []string{"-n", "-oX", "-", "--host-timeout", nmapDuration(profile.HostTimeout), "--max-retries", "2"}
	if ipv6 {
		args = append(args, "-6")
	}
	if profile.Name == "fast" && !profile.ServiceDetection {
		args = append(args, "-sn", "-T4")
	}
	if profile.ServiceDetection {
		args = append(args, "-sV", "--version-light")
	}
	if profile.Thorough {
		args = append(args, "-p", "1-65535", "--max-rate", "500")
	}
	return append(args, targets...)
}

func validateNmapAddressFamily(targets []netip.Addr) error {
	if len(targets) == 0 {
		return errors.New("at least one target is required")
	}
	wantIPv4 := targets[0].Is4()
	if !targets[0].IsValid() {
		return errors.New("invalid Nmap target address")
	}
	for _, target := range targets[1:] {
		if !target.IsValid() {
			return errors.New("invalid Nmap target address")
		}
		if target.Is4() != wantIPv4 {
			return errors.New("Nmap target batch cannot mix IPv4 and IPv6 addresses")
		}
	}
	return nil
}

// Nmap accepts a single integer plus a time suffix. Go's Duration.String can
// emit compound values such as "2m30s", which Nmap rejects as a bogus option.
func nmapDuration(duration time.Duration) string {
	seconds := max(int64(1), (duration.Milliseconds()+999)/1000)
	return strconv.FormatInt(seconds, 10) + "s"
}

func ParseXML(reader io.Reader) (ParsedRun, error) {
	limited, err := io.ReadAll(io.LimitReader(reader, maxXMLOutput+1))
	if err != nil {
		return ParsedRun{}, fmt.Errorf("read nmap XML: %w", err)
	}
	if len(limited) > maxXMLOutput {
		return ParsedRun{}, errors.New("nmap XML exceeds 16 MiB limit")
	}
	// Nmap always emits this inert declaration. Strip only that exact form;
	// every other DOCTYPE and all entity declarations remain forbidden.
	limited = bytes.Replace(limited, []byte("<!DOCTYPE nmaprun>"), nil, 1)
	upper := bytes.ToUpper(limited)
	if bytes.Contains(upper, []byte("<!DOCTYPE")) || bytes.Contains(upper, []byte("<!ENTITY")) {
		return ParsedRun{}, errors.New("nmap XML contains a forbidden declaration")
	}
	type xmlAddress struct {
		Address  string `xml:"addr,attr"`
		AddrType string `xml:"addrtype,attr"`
		Vendor   string `xml:"vendor,attr"`
	}
	type xmlHostname struct {
		Name string `xml:"name,attr"`
	}
	type xmlService struct {
		Name       string `xml:"name,attr"`
		Product    string `xml:"product,attr"`
		Version    string `xml:"version,attr"`
		ExtraInfo  string `xml:"extrainfo,attr"`
		Confidence int    `xml:"conf,attr"`
	}
	type xmlPort struct {
		Protocol string `xml:"protocol,attr"`
		PortID   int    `xml:"portid,attr"`
		State    struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service xmlService `xml:"service"`
	}
	type xmlHost struct {
		Status struct {
			State string `xml:"state,attr"`
		} `xml:"status"`
		Addresses []xmlAddress  `xml:"address"`
		Hostnames []xmlHostname `xml:"hostnames>hostname"`
		Ports     []xmlPort     `xml:"ports>port"`
		OSMatches []struct {
			Name     string `xml:"name,attr"`
			Accuracy int    `xml:"accuracy,attr"`
		} `xml:"os>osmatch"`
	}
	var document struct {
		Scanner  string    `xml:"scanner,attr"`
		Version  string    `xml:"version,attr"`
		Args     string    `xml:"args,attr"`
		Hosts    []xmlHost `xml:"host"`
		RunStats struct {
			Finished struct {
				Errormsg string `xml:"errormsg,attr"`
			} `xml:"finished"`
		} `xml:"runstats"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(limited))
	decoder.Strict = true
	if err := decoder.Decode(&document); err != nil {
		return ParsedRun{}, fmt.Errorf("parse nmap XML: %w", err)
	}
	result := ParsedRun{ScannerVersion: document.Scanner + " " + document.Version, Args: document.Args}
	if document.RunStats.Finished.Errormsg != "" {
		result.Warnings = append(result.Warnings, document.RunStats.Finished.Errormsg)
	}
	for _, rawHost := range document.Hosts {
		host := Host{Status: rawHost.Status.State}
		vendors := []string{}
		for _, address := range rawHost.Addresses {
			if parsed, err := netip.ParseAddr(address.Address); err == nil {
				host.Addresses = appendUnique(host.Addresses, parsed.String())
				continue
			}
			if strings.EqualFold(address.AddrType, "mac") {
				parsed, err := net.ParseMAC(address.Address)
				if err != nil || len(parsed) != 6 {
					continue
				}
				host.MACAddresses = appendUnique(host.MACAddresses, strings.ToLower(parsed.String()))
				vendor := strings.TrimSpace(strings.ToValidUTF8(address.Vendor, ""))
				if vendor != "" && len(vendor) <= 256 {
					vendors = appendUnique(vendors, vendor)
				}
			}
		}
		for _, hostname := range rawHost.Hostnames {
			if hostname.Name != "" && len(hostname.Name) <= 253 {
				host.Hostnames = append(host.Hostnames, hostname.Name)
			}
		}
		for _, port := range rawHost.Ports {
			if port.State.State != "open" || port.PortID < 1 || port.PortID > 65535 {
				continue
			}
			host.Services = append(host.Services, contracts.Service{Port: uint16(port.PortID), Protocol: port.Protocol, Name: valueOrUnknown(port.Service.Name), Product: port.Service.Product, Version: port.Service.Version, ExtraInfo: port.Service.ExtraInfo, Confidence: port.Service.Confidence})
		}
		bestAccuracy := -1
		for _, match := range rawHost.OSMatches {
			name := strings.TrimSpace(strings.ToValidUTF8(match.Name, ""))
			if name == "" || len(name) > 512 || match.Accuracy < 0 || match.Accuracy > 100 {
				continue
			}
			if match.Accuracy > bestAccuracy || (match.Accuracy == bestAccuracy && name < host.OS) {
				host.OS = name
				bestAccuracy = match.Accuracy
			}
		}
		sort.Strings(host.MACAddresses)
		sort.Strings(vendors)
		if len(vendors) > 0 {
			host.Vendor = vendors[0]
		}
		result.Hosts = append(result.Hosts, host)
	}
	return result, nil
}

type fixedBuffer struct {
	buffer  bytes.Buffer
	maximum int
}

func (buffer *fixedBuffer) Write(data []byte) (int, error) {
	remaining := buffer.maximum - buffer.buffer.Len()
	if remaining <= 0 {
		return 0, errors.New("subprocess output limit exceeded")
	}
	if len(data) > remaining {
		_, _ = buffer.buffer.Write(data[:remaining])
		return remaining, errors.New("subprocess output limit exceeded")
	}
	return buffer.buffer.Write(data)
}

func (buffer *fixedBuffer) Bytes() []byte  { return buffer.buffer.Bytes() }
func (buffer *fixedBuffer) String() string { return buffer.buffer.String() }
func (buffer *fixedBuffer) Len() int       { return buffer.buffer.Len() }

func valueOrUnknown(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func formatTargets(targets []netip.Addr) []string {
	formatted := make([]string, len(targets))
	for index, target := range targets {
		formatted[index] = target.String()
	}
	return formatted
}
