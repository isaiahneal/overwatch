package scanner

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/isaiahneal/overwatch/internal/discovery"
)

type recordingBackend struct {
	name    string
	version string
	err     error
	calls   int
}

func (backend *recordingBackend) Name() string { return backend.name }
func (backend *recordingBackend) Version(context.Context) (string, error) {
	return backend.version, backend.err
}
func (backend *recordingBackend) Scan(context.Context, []netip.Addr, Profile) ([]BatchResult, error) {
	backend.calls++
	return []BatchResult{{Number: 0}}, backend.err
}

func TestSelectorChoosesARPOnlyForEligibleFastIPv4(t *testing.T) {
	arp := &recordingBackend{name: "arp-scan", version: "arp 1"}
	nmap := &recordingBackend{name: "nmap", version: "nmap 1"}
	selector := Selector{ARP: arp, Nmap: nmap}
	ipv4 := []netip.Addr{netip.MustParseAddr("192.168.1.2")}
	if _, err := selector.Scan(t.Context(), ipv4, fastProfile()); err != nil {
		t.Fatal(err)
	}
	if arp.calls != 1 || nmap.calls != 0 {
		t.Fatalf("eligible scan calls: arp=%d nmap=%d", arp.calls, nmap.calls)
	}
	routine := fastProfile()
	routine.Name = "routine"
	if _, err := selector.Scan(t.Context(), ipv4, routine); err != nil {
		t.Fatal(err)
	}
	if _, err := selector.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("fd00::2")}, fastProfile()); err != nil {
		t.Fatal(err)
	}
	if arp.calls != 1 || nmap.calls != 2 {
		t.Fatalf("fallback scan calls: arp=%d nmap=%d", arp.calls, nmap.calls)
	}
}

func TestSelectorFallsBackForUnavailableOrInappropriateARP(t *testing.T) {
	for _, arpError := range []error{ErrARPScanUnavailable, fmtWrapped(ErrARPScanInappropriate)} {
		arp := &recordingBackend{name: "arp-scan", err: arpError}
		nmap := &recordingBackend{name: "nmap"}
		selector := Selector{ARP: arp, Nmap: nmap}
		if _, err := selector.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.2")}, fastProfile()); err != nil {
			t.Fatalf("fallback failed: %v", err)
		}
		if arp.calls != 1 || nmap.calls != 1 {
			t.Fatalf("fallback calls: arp=%d nmap=%d", arp.calls, nmap.calls)
		}
	}
}

func TestSelectorFallsBackWhenARPScanLacksPrivileges(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "arp-scan")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nprintf 'operation not permitted\\n' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	validator, _ := discovery.NewScopeValidator([]string{"192.168.1.0/24"}, 32)
	arp := ARPScan{
		Executable: executable,
		Scope:      validator,
		DirectlyAttached: func([]netip.Addr) (string, bool) {
			return "en0", true
		},
	}
	nmap := &recordingBackend{name: "nmap"}
	selector := Selector{ARP: arp, Nmap: nmap}
	results, err := selector.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.2")}, fastProfile())
	if err != nil || nmap.calls != 1 || len(results) != 1 {
		t.Fatalf("fallback = (%+v, %v), nmap calls=%d", results, err, nmap.calls)
	}
}

func TestSelectorDoesNotHideUnexpectedARPFailure(t *testing.T) {
	unexpected := errors.New("unexpected failure")
	arp := &recordingBackend{name: "arp-scan", err: unexpected}
	nmap := &recordingBackend{name: "nmap"}
	selector := Selector{ARP: arp, Nmap: nmap}
	_, err := selector.Scan(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.2")}, fastProfile())
	if !errors.Is(err, unexpected) || nmap.calls != 0 {
		t.Fatalf("unexpected error was hidden: err=%v nmap calls=%d", err, nmap.calls)
	}
}

func TestSelectorVersionReportsOptionalBackend(t *testing.T) {
	selector := Selector{ARP: &recordingBackend{version: "arp-scan 1"}, Nmap: &recordingBackend{version: "nmap 7"}}
	version, err := selector.Version(t.Context())
	if err != nil || version != "arp-scan 1; fallback nmap 7" {
		t.Fatalf("Version() = %q, %v", version, err)
	}
}

func TestSelectorSelectReturnsPreflightedBackendWithoutScanning(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "arp-scan")
	marker := filepath.Join(directory, "scan-ran")
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'arp-scan 1.10.0\\n'; exit 0; fi\ntouch \"" + marker + "\"\n"
	if err := os.WriteFile(executable, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	validator, _ := discovery.NewScopeValidator([]string{"192.168.1.0/24"}, 32)
	arp := ARPScan{
		Executable: executable,
		Scope:      validator,
		DirectlyAttached: func([]netip.Addr) (string, bool) {
			return "en0", true
		},
	}
	nmap := &recordingBackend{name: "nmap", version: "nmap 7.99"}
	selector := Selector{ARP: arp, Nmap: nmap}
	selected, version := selector.Select(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.2")}, fastProfile())
	if selected == nil || selected.Name() != "arp-scan" || version != "arp-scan 1.10.0" {
		t.Fatalf("Select() = (%v, %q), want arp-scan", selected, version)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight ran a scan: %v", err)
	}

	unavailable := arp
	unavailable.Executable = filepath.Join(directory, "missing")
	selected, version = (Selector{ARP: unavailable, Nmap: nmap}).Select(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.2")}, fastProfile())
	if selected == nil || selected.Name() != "nmap" || version != "nmap 7.99" {
		t.Fatalf("unavailable Select() = (%v, %q), want Nmap fallback", selected, version)
	}

	offLink := arp
	offLink.DirectlyAttached = func([]netip.Addr) (string, bool) { return "", false }
	selected, version = (Selector{ARP: offLink, Nmap: nmap}).Select(t.Context(), []netip.Addr{netip.MustParseAddr("192.168.1.2")}, fastProfile())
	if selected == nil || selected.Name() != "nmap" || version != "nmap 7.99" {
		t.Fatalf("off-link Select() = (%v, %q), want Nmap fallback", selected, version)
	}
}

func fmtWrapped(err error) error { return errors.Join(errors.New("wrapped"), err) }
