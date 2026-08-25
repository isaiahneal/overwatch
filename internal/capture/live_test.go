package capture

import (
	"errors"
	"net"
	"os"
	"testing"
)

func TestDiagnoseInterfaceDistinguishesMissingBackendPermissionAndVerifiedOpen(t *testing.T) {
	found := func(name string) (*net.Interface, error) { return &net.Interface{Name: name}, nil }
	missing := func(string) (*net.Interface, error) { return nil, errors.New("not found") }
	if diagnostic := diagnoseInterface("en-missing", true, missing, func(string) error { return nil }); diagnostic.Exists || diagnostic.OpenAttempted || diagnostic.PermissionState != "missing" {
		t.Fatalf("missing diagnostic=%+v", diagnostic)
	}
	if diagnostic := diagnoseInterface("en0", false, found, func(string) error { t.Fatal("unexpected probe"); return nil }); !diagnostic.Exists || diagnostic.OpenAttempted || diagnostic.PermissionState != "backend-unavailable" {
		t.Fatalf("backend diagnostic=%+v", diagnostic)
	}
	if diagnostic := diagnoseInterface("en0", true, found, func(string) error { return os.ErrPermission }); !diagnostic.Exists || !diagnostic.OpenAttempted || diagnostic.OpenSucceeded || diagnostic.PermissionState != "denied" {
		t.Fatalf("permission diagnostic=%+v", diagnostic)
	}
	if diagnostic := diagnoseInterface("en0", true, found, func(string) error { return nil }); !diagnostic.Exists || !diagnostic.OpenAttempted || !diagnostic.OpenSucceeded || diagnostic.PermissionState != "verified" {
		t.Fatalf("verified diagnostic=%+v", diagnostic)
	}
}

func TestDiagnoseInterfaceDoesNotProbeWhenUnconfigured(t *testing.T) {
	diagnostic := diagnoseInterface("", true, func(string) (*net.Interface, error) {
		t.Fatal("unexpected interface lookup")
		return nil, nil
	}, func(string) error {
		t.Fatal("unexpected capture probe")
		return nil
	})
	if diagnostic.PermissionState != "not-configured" {
		t.Fatalf("diagnostic=%+v", diagnostic)
	}
}
