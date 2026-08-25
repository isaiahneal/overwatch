package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/discovery"
)

const fixtureXML = `<?xml version="1.0"?><nmaprun scanner="nmap" version="7.99" args="safe"><host><status state="up"/><address addr="192.168.1.10" addrtype="ipv4"/><hostnames><hostname name="server.local"/></hostnames><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.9" conf="10"/></port><port protocol="tcp" portid="23"><state state="closed"/></port></ports></host><runstats><finished errormsg="partial warning"/></runstats></nmaprun>`

func TestParseXML(t *testing.T) {
	run, err := ParseXML(strings.NewReader(fixtureXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Hosts) != 1 || len(run.Hosts[0].Services) != 1 || run.Hosts[0].Services[0].Port != 22 || len(run.Warnings) != 1 {
		t.Fatalf("unexpected parse: %+v", run)
	}
}

func TestParseXMLRetainsMACVendorAndBestOSEvidence(t *testing.T) {
	input := `<?xml version="1.0"?><nmaprun scanner="nmap" version="7.99"><host><status state="up"/><address addr="192.168.1.10" addrtype="ipv4"/><address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Example Devices"/><os><osmatch name="Less likely OS" accuracy="85"/><osmatch name="Home Server OS" accuracy="98"/></os></host></nmaprun>`
	run, err := ParseXML(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Hosts) != 1 || !reflect.DeepEqual(run.Hosts[0].MACAddresses, []string{"aa:bb:cc:dd:ee:ff"}) || run.Hosts[0].Vendor != "Example Devices" || run.Hosts[0].OS != "Home Server OS" {
		t.Fatalf("link-layer or OS evidence was lost: %+v", run.Hosts)
	}
}

func TestParseXMLAcceptsNmapInertDoctype(t *testing.T) {
	input := strings.Replace(fixtureXML, `<?xml version="1.0"?>`, `<?xml version="1.0"?>\n<!DOCTYPE nmaprun>`, 1)
	if _, err := ParseXML(strings.NewReader(input)); err != nil {
		t.Fatalf("real Nmap doctype was rejected: %v", err)
	}
}

func TestRunnerCancellationStopsProcessGroup(t *testing.T) {
	if testing.Short() {
		t.Skip("process lifecycle test")
	}
	directory := t.TempDir()
	script := filepath.Join(directory, "slow-scanner")
	contents := "#!/bin/sh\nsleep 30 &\nwait\n"
	if err := os.WriteFile(script, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
	validator, _ := discovery.NewScopeValidator([]string{"192.168.1.0/24"}, 10)
	runner := Runner{Executable: script, Scope: validator}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	results, err := runner.Scan(ctx, []netip.Addr{netip.MustParseAddr("192.168.1.10")}, Profile{Name: "fast", Timeout: time.Minute, HostTimeout: time.Second, BatchSize: 1, ParallelBatches: 1})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected scan error: %v", err)
	}
	if time.Since(started) > 3*time.Second || len(results) != 1 || results[0].Error == "" {
		t.Fatalf("cancellation was not bounded: elapsed=%s results=%s", time.Since(started), fmt.Sprint(results))
	}
}

func TestParseXMLRejectsDeclarationsAndMalformedInput(t *testing.T) {
	for _, input := range []string{`<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun/>`, `<nmaprun><host></nmaprun>`} {
		if _, err := ParseXML(strings.NewReader(input)); err == nil {
			t.Fatalf("unsafe XML accepted: %s", input)
		}
	}
}

func TestArgumentsDoNotProvideRawPassthrough(t *testing.T) {
	profile := Profile{Name: "routine", Timeout: time.Minute, HostTimeout: 2*time.Minute + 30*time.Second, BatchSize: 10, ParallelBatches: 1, ServiceDetection: true}
	args := arguments(profile, []string{"192.168.1.1"}, false)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-oX -") || !strings.Contains(joined, "--host-timeout 150s") || !strings.HasSuffix(joined, "192.168.1.1") {
		t.Fatalf("unsafe or incomplete arguments: %v", args)
	}
}

func TestFastArgumentsUseBoundedDiscoveryTiming(t *testing.T) {
	profile := Profile{Name: "fast", Timeout: 3 * time.Minute, HostTimeout: 90 * time.Second, BatchSize: 256, ParallelBatches: 1}
	joined := strings.Join(arguments(profile, []string{"192.168.1.1"}, false), " ")
	if !strings.Contains(joined, "-sn -T4") {
		t.Fatalf("fast discovery timing template missing: %s", joined)
	}
}

func TestArgumentsEnableIPv6OnlyForIPv6Targets(t *testing.T) {
	profile := Profile{Name: "fast", Timeout: 3 * time.Minute, HostTimeout: 90 * time.Second, BatchSize: 256, ParallelBatches: 1}
	ipv4 := arguments(profile, []string{"192.168.1.1"}, false)
	ipv6 := arguments(profile, []string{"fd00::1"}, true)
	if slices.Contains(ipv4, "-6") {
		t.Fatalf("IPv4 arguments unexpectedly enable IPv6: %v", ipv4)
	}
	if !slices.Contains(ipv6, "-6") {
		t.Fatalf("IPv6 arguments omit -6: %v", ipv6)
	}
}

func TestRunnerRejectsMixedAddressFamiliesBeforeExecution(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.1.0/24", "fd00::/120"}, 512)
	if err != nil {
		t.Fatal(err)
	}
	runner := Runner{Executable: "/definitely/not/executed", Scope: validator}
	_, err = runner.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00::10")}, Profile{Name: "fast", Timeout: time.Minute, HostTimeout: time.Second, BatchSize: 2, ParallelBatches: 1})
	if err == nil || !strings.Contains(err.Error(), "cannot mix IPv4 and IPv6") {
		t.Fatalf("mixed-family scan err=%v", err)
	}
}

func TestResolveNmapExecutableUsesPATH(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "nmap")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory)
	if got := resolveNmapExecutable(""); got != executable {
		t.Fatalf("resolved executable=%q want=%q", got, executable)
	}
}

func TestResolveNmapExecutableUsesKnownInstallationWhenPATHRestricted(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "nmap")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	originalCandidates := defaultNmapCandidates
	defaultNmapCandidates = []string{executable}
	t.Cleanup(func() { defaultNmapCandidates = originalCandidates })
	if got := resolveNmapExecutable(""); got != executable {
		t.Fatalf("resolved executable=%q want=%q", got, executable)
	}
}

func TestResolveNmapExecutablePreservesExplicitPath(t *testing.T) {
	const executable = "/custom/scanner/nmap"
	if got := resolveNmapExecutable(executable); got != executable {
		t.Fatalf("resolved executable=%q want=%q", got, executable)
	}
}

func TestRunnerRejectsPublicTargetBeforeExecution(t *testing.T) {
	validator, _ := discovery.NewScopeValidator([]string{"10.0.0.0/8"}, 10)
	runner := Runner{Executable: "/definitely/not/executed", Scope: validator}
	_, err := runner.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("8.8.8.8")}, Profile{Name: "fast", Timeout: time.Minute, HostTimeout: time.Second, BatchSize: 1, ParallelBatches: 1})
	if !errors.Is(err, discovery.ErrPublicDenied) {
		t.Fatalf("expected public denial, got %v", err)
	}
}

func FuzzParseXML(f *testing.F) {
	f.Add(fixtureXML)
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 1<<20 {
			return
		}
		_, _ = ParseXML(strings.NewReader(input))
	})
}
