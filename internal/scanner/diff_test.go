package scanner

import (
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestCalculateScanDiffCoversDiscoveryChanges(t *testing.T) {
	observedAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	previous := []Host{
		{Status: "up", Addresses: []string{"192.168.1.10"}},
		{
			Status:       "up",
			Addresses:    []string{"192.168.1.20"},
			Hostnames:    []string{"old.local"},
			MACAddresses: []string{"00:11:22:33:44:55"},
			Vendor:       "Old Vendor",
			OS:           "Old OS",
			Services: []contracts.Service{
				{Port: 22, Protocol: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.0"},
				{Port: 80, Protocol: "tcp", Name: "http", Product: "Old Server", Version: "1.0"},
			},
		},
	}
	current := []Host{
		{
			Status:       "up",
			Addresses:    []string{"192.168.1.20"},
			Hostnames:    []string{"new.local"},
			MACAddresses: []string{"00:11:22:33:44:66"},
			Vendor:       "New Vendor",
			OS:           "New OS",
			Services: []contracts.Service{
				{Port: 53, Protocol: "udp", Name: "domain", Product: "Resolver", Version: "2.0"},
				{Port: 80, Protocol: "tcp", Name: "http-alt", Product: "New Server", Version: "2.0"},
			},
		},
		{Status: "up", Addresses: []string{"192.168.1.30"}},
		{Status: "up", Addresses: []string{"192.168.1.40"}},
	}
	options := ScanDiffOptions{
		ScanID:         "scan-new",
		PreviousScanID: "scan-old",
		ObservedAt:     observedAt,
		PreviouslySeen: map[string]bool{"192.168.1.30": true},
	}
	diff, err := CalculateScanDiff(previous, current, options)
	if err != nil {
		t.Fatal(err)
	}
	wantTypes := []string{
		DifferenceMissingHost,
		DifferenceNewPort,
		DifferenceClosedPort,
		DifferenceServiceChanged,
		DifferenceVersionChanged,
		DifferenceHostnameChanged,
		DifferenceOSEvidenceChanged,
		DifferenceMACVendorChanged,
		DifferenceReturnedHost,
		DifferenceNewHost,
	}
	gotTypes := make([]string, 0, len(diff.Items))
	for _, item := range diff.Items {
		gotTypes = append(gotTypes, item.Type)
		if item.ID == "" || item.ObservedAt != observedAt || item.Before == nil || item.After == nil {
			t.Fatalf("incomplete difference: %+v", item)
		}
	}
	if !reflect.DeepEqual(gotTypes, wantTypes) {
		t.Fatalf("types = %v, want %v\nitems=%+v", gotTypes, wantTypes, diff.Items)
	}
	if diff.ScanID != options.ScanID || diff.PreviousScanID != options.PreviousScanID {
		t.Fatalf("scan identity lost: %+v", diff)
	}
}

func TestCalculateScanDiffIsOrderIndependent(t *testing.T) {
	observedAt := time.Date(2026, 8, 25, 13, 0, 0, 0, time.UTC)
	previous := []Host{{
		Status:       "up",
		Addresses:    []string{"192.168.1.20"},
		Hostnames:    []string{"B.local", "a.local."},
		MACAddresses: []string{"00:11:22:33:44:66", "00:11:22:33:44:55"},
		Services: []contracts.Service{
			{Port: 443, Protocol: "tcp", Name: "https", Version: "1"},
			{Port: 22, Protocol: "tcp", Name: "ssh", Version: "1"},
		},
	}}
	current := []Host{{
		Status:       "up",
		Addresses:    []string{"192.168.1.20"},
		Hostnames:    []string{"A.LOCAL", "b.local."},
		MACAddresses: []string{"00:11:22:33:44:55", "00:11:22:33:44:66"},
		Services: []contracts.Service{
			{Port: 22, Protocol: "TCP", Name: "ssh", Version: "2"},
			{Port: 443, Protocol: "tcp", Name: "https", Version: "1"},
		},
	}}
	options := ScanDiffOptions{ScanID: "scan-2", PreviousScanID: "scan-1", ObservedAt: observedAt}
	first, err := CalculateScanDiff(previous, current, options)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(previous[0].Services, func(i, j int) bool { return previous[0].Services[i].Port < previous[0].Services[j].Port })
	sort.Slice(current[0].Services, func(i, j int) bool { return current[0].Services[i].Port > current[0].Services[j].Port })
	second, err := CalculateScanDiff(current, previous, ScanDiffOptions{ScanID: "reverse", ObservedAt: observedAt})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 1 || first.Items[0].Type != DifferenceVersionChanged {
		t.Fatalf("case or ordering produced noise: %+v", first.Items)
	}
	if len(second.Items) != 1 || second.Items[0].Type != DifferenceVersionChanged {
		t.Fatalf("reverse ordering produced noise: %+v", second.Items)
	}
	third, err := CalculateScanDiff(previous, current, options)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, third) {
		t.Fatalf("same facts produced nondeterministic output:\nfirst=%+v\nthird=%+v", first, third)
	}
}

func TestCalculateScanDiffEnforcesBounds(t *testing.T) {
	tooMany := make([]Host, maxDiffHosts+1)
	if _, err := CalculateScanDiff(tooMany, nil, ScanDiffOptions{}); !errors.Is(err, ErrScanDiffInputTooLarge) {
		t.Fatalf("expected host bound error, got %v", err)
	}
	previous := []Host{{Status: "up", Addresses: []string{"192.168.1.1"}, Services: []contracts.Service{{Port: 22, Protocol: "tcp", Name: "ssh"}}}}
	current := []Host{{Status: "up", Addresses: []string{"192.168.1.1"}, Services: []contracts.Service{{Port: 80, Protocol: "tcp", Name: "http"}}}}
	_, err := CalculateScanDiff(previous, current, ScanDiffOptions{MaximumItems: 1})
	if !errors.Is(err, ErrScanDiffItemLimit) {
		t.Fatalf("expected item bound error, got %v", err)
	}
	overlong := []Host{{Status: "up", Addresses: []string{"192.168.1.1"}, Vendor: string(make([]byte, maxDiffScalarInput+1))}}
	if _, err := CalculateScanDiff(nil, overlong, ScanDiffOptions{}); !errors.Is(err, ErrScanDiffInputTooLarge) {
		t.Fatalf("expected string bound error, got %v", err)
	}
}

func TestCalculateScanDiffReturnsNonNilEmptyItems(t *testing.T) {
	diff, err := CalculateScanDiff(nil, nil, ScanDiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if diff.Items == nil || len(diff.Items) != 0 {
		t.Fatalf("empty diff = %+v", diff)
	}
}
