package scanner

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/isaiahneal/overwatch/internal/discovery"
)

func TestParseARPScanNormalizesAndBoundsEvidence(t *testing.T) {
	targets := []netip.Addr{netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.168.1.10")}
	input := strings.Join([]string{
		"192.168.1.20\tAA:BB:CC:DD:EE:FF\tAcme Home Devices",
		"192.168.1.10  02:00:00:00:00:01  (Unknown: locally administered)",
		"192.168.1.20\taa:bb:cc:dd:ee:01\tSecond observation",
		"192.168.1.99\t00:11:22:33:44:55\tUnexpected target",
		"not-an-address\t00:11:22:33:44:55\tIgnored",
	}, "\n")
	hosts, err := parseARPScan(strings.NewReader(input), targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 || hosts[0].Addresses[0] != "192.168.1.10" || hosts[1].Addresses[0] != "192.168.1.20" {
		t.Fatalf("unexpected hosts: %+v", hosts)
	}
	if got, want := hosts[1].MACAddresses, []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:ff"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("MACs = %v, want %v", got, want)
	}
	if hosts[1].Vendor != "Acme Home Devices" || hosts[1].Status != "up" {
		t.Fatalf("evidence was not retained: %+v", hosts[1])
	}
}

func TestParseARPScanRejectsOversizedOutput(t *testing.T) {
	_, err := parseARPScan(strings.NewReader(strings.Repeat("x", maxARPScanOutput+1)), []netip.Addr{netip.MustParseAddr("192.168.1.10")})
	if err == nil {
		t.Fatal("oversized arp-scan output was accepted")
	}
}

func TestARPScanUsesFixedArgumentsAndParsesResults(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "arp-scan")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'arp-scan 1.10.0\n'
  exit 0
fi
if [ "$1" != "--plain" ] || [ "$2" != "--numeric" ] || [ "$3" != "--retry=2" ] || [ "$4" != "--timeout=500" ] || [ "$5" != "--interface=en0" ] || [ "$6" != "192.168.1.10" ] || [ "$#" != "6" ]; then
  printf 'unexpected args\n' >&2
  exit 9
fi
printf '192.168.1.10\tAA:BB:CC:DD:EE:FF\tExample Vendor\n'
`
	if err := os.WriteFile(executable, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	validator, _ := discovery.NewScopeValidator([]string{"192.168.1.0/24"}, 32)
	backend := ARPScan{
		Executable: executable,
		Scope:      validator,
		DirectlyAttached: func([]netip.Addr) (string, bool) {
			return "en0", true
		},
	}
	version, err := backend.Version(t.Context())
	if err != nil || version != "arp-scan 1.10.0" {
		t.Fatalf("Version() = %q, %v", version, err)
	}
	results, err := backend.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.10")}, fastProfile())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Error != "" || results[0].ExitStatus != 0 || len(results[0].Hosts) != 1 || results[0].Hosts[0].Vendor != "Example Vendor" {
		t.Fatalf("unexpected result: %+v", results)
	}
}

func TestARPScanUnavailableAndInappropriateAreTyped(t *testing.T) {
	validator, _ := discovery.NewScopeValidator([]string{"192.168.1.0/24", "fd00::/64"}, 32)
	direct := func([]netip.Addr) (string, bool) { return "en0", true }
	backend := ARPScan{Executable: filepath.Join(t.TempDir(), "missing"), Scope: validator, DirectlyAttached: direct}
	_, err := backend.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.10")}, fastProfile())
	if !errors.Is(err, ErrARPScanUnavailable) {
		t.Fatalf("expected unavailable error, got %v", err)
	}
	routine := fastProfile()
	routine.Name = "routine"
	_, err = backend.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.10")}, routine)
	if !errors.Is(err, ErrARPScanInappropriate) {
		t.Fatalf("expected profile to be inappropriate, got %v", err)
	}
	backend.DirectlyAttached = func([]netip.Addr) (string, bool) { return "", false }
	_, err = backend.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.10")}, fastProfile())
	if !errors.Is(err, ErrARPScanInappropriate) {
		t.Fatalf("expected off-link target to be inappropriate, got %v", err)
	}
	backend.DirectlyAttached = direct
	_, err = backend.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("fd00::10")}, fastProfile())
	if !errors.Is(err, ErrARPScanInappropriate) {
		t.Fatalf("expected IPv6 target to be inappropriate, got %v", err)
	}
}

func TestARPScanPrivilegeFailureIsUnavailableForFallback(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "arp-scan")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nprintf 'pcap_activate: Permission denied\\n' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	validator, _ := discovery.NewScopeValidator([]string{"192.168.1.0/24"}, 32)
	backend := ARPScan{
		Executable: executable,
		Scope:      validator,
		DirectlyAttached: func([]netip.Addr) (string, bool) {
			return "en0", true
		},
	}
	results, err := backend.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.10")}, fastProfile())
	if !errors.Is(err, ErrARPScanUnavailable) || len(results) != 1 || results[0].Error == "" {
		t.Fatalf("privilege failure = (%+v, %v), want typed unavailable error", results, err)
	}
}

func TestARPScanCancellationStopsProcessGroup(t *testing.T) {
	if testing.Short() {
		t.Skip("process lifecycle test")
	}
	executable := filepath.Join(t.TempDir(), "arp-scan")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nsleep 30 &\nwait\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	validator, _ := discovery.NewScopeValidator([]string{"192.168.1.0/24"}, 32)
	backend := ARPScan{
		Executable: executable,
		Scope:      validator,
		DirectlyAttached: func([]netip.Addr) (string, bool) {
			return "en0", true
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	results, err := backend.Scan(ctx, []netip.Addr{netip.MustParseAddr("192.168.1.10")}, fastProfile())
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected scan error: %v", err)
	}
	if time.Since(started) > 3*time.Second || len(results) != 1 || results[0].Error == "" {
		t.Fatalf("cancellation was not bounded: elapsed=%s results=%+v", time.Since(started), results)
	}
}

func TestARPScanEnforcesScopeBeforeExecution(t *testing.T) {
	validator, _ := discovery.NewScopeValidator([]string{"10.0.0.0/8"}, 32)
	backend := ARPScan{
		Executable: "/definitely/not/executed",
		Scope:      validator,
		DirectlyAttached: func([]netip.Addr) (string, bool) {
			return "en0", true
		},
	}
	_, err := backend.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}, fastProfile())
	if !errors.Is(err, discovery.ErrPublicDenied) {
		t.Fatalf("expected public target denial, got %v", err)
	}
}

func TestARPScanArgumentsHaveNoPassthroughSurface(t *testing.T) {
	got := arpScanArguments("en0", []string{"192.168.1.1"})
	want := []string{"--plain", "--numeric", "--retry=2", "--timeout=500", "--interface=en0", "192.168.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("arguments = %v, want fixed template %v", got, want)
	}
}

func TestResolveARPScanExecutableUsesKnownInstallForDefaultName(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "arp-scan")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	original := defaultARPScanCandidates
	defaultARPScanCandidates = []string{executable}
	t.Cleanup(func() { defaultARPScanCandidates = original })
	got, err := resolveARPScanExecutable("arp-scan")
	if err != nil || got != executable {
		t.Fatalf("resolveARPScanExecutable() = %q, %v; want %q", got, err, executable)
	}
}

func TestBoundedTextPreservesUTF8(t *testing.T) {
	if got := boundedText("café", 4); got != "caf" || !utf8.ValidString(got) {
		t.Fatalf("bounded text = %q", got)
	}
}

func fastProfile() Profile {
	return Profile{Name: "fast", Timeout: time.Minute, HostTimeout: time.Second, BatchSize: 256, ParallelBatches: 1}
}
