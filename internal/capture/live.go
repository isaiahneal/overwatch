package capture

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type Capability struct {
	OS               string   `json:"os"`
	Backend          string   `json:"backend"`
	Interfaces       []string `json:"interfaces"`
	PrivilegesLikely bool     `json:"privileges_likely"`
	PermissionState  string   `json:"permission_state"`
	Available        bool     `json:"available"`
	Diagnostic       string   `json:"diagnostic"`
}

// InterfaceDiagnostic distinguishes configuration mistakes from capture
// backend and permission failures. Opening is a short, packet-free probe; it
// does not start the sensor read loop.
type InterfaceDiagnostic struct {
	Interface       string `json:"interface"`
	Exists          bool   `json:"exists"`
	OpenAttempted   bool   `json:"open_attempted"`
	OpenSucceeded   bool   `json:"open_succeeded"`
	PermissionState string `json:"permission_state"`
	Diagnostic      string `json:"diagnostic"`
}

type LiveOptions struct {
	DecodeOptions
	SnapshotLength int32
	Promiscuous    bool
	ReadTimeout    time.Duration
	ReportStats    func(LiveStats)
}

type LiveStats struct {
	PacketsReceived  uint64 `json:"packets_received"`
	PacketsDropped   uint64 `json:"packets_dropped"`
	InterfaceDropped uint64 `json:"interface_dropped"`
}

type LiveBackend interface {
	Capture(context.Context, LiveOptions, func(contracts.Event) error) error
}

func Capabilities() Capability {
	capability := backendCapability()
	capability.OS = runtime.GOOS
	interfaces, err := net.Interfaces()
	if err != nil {
		capability.Diagnostic += "; interface enumeration failed: " + err.Error()
		return capability
	}
	for _, networkInterface := range interfaces {
		capability.Interfaces = append(capability.Interfaces, networkInterface.Name)
	}
	switch {
	case !capability.Available:
		capability.PermissionState = "not-applicable"
	case capability.PrivilegesLikely:
		capability.PermissionState = "likely-available"
	default:
		capability.PermissionState = "requires-runtime-validation"
	}
	if len(capability.Interfaces) == 0 {
		capability.Available = false
		capability.PermissionState = "unavailable"
		capability.Diagnostic += "; no capture interfaces are available"
	}
	return capability
}

// DiagnoseInterface verifies that a configured interface exists and, when a
// live backend is compiled in, performs an actual open/close permission probe.
func DiagnoseInterface(interfaceName string) InterfaceDiagnostic {
	return diagnoseInterface(interfaceName, backendCapability().Available, net.InterfaceByName, probeInterfaceOpen)
}

func diagnoseInterface(interfaceName string, backendAvailable bool, lookup func(string) (*net.Interface, error), probe func(string) error) InterfaceDiagnostic {
	interfaceName = strings.TrimSpace(interfaceName)
	diagnostic := InterfaceDiagnostic{Interface: interfaceName}
	if interfaceName == "" {
		diagnostic.PermissionState = "not-configured"
		diagnostic.Diagnostic = "no live capture interface is configured"
		return diagnostic
	}
	if _, err := lookup(interfaceName); err != nil {
		diagnostic.PermissionState = "missing"
		diagnostic.Diagnostic = "configured capture interface does not exist"
		return diagnostic
	}
	diagnostic.Exists = true
	if !backendAvailable {
		diagnostic.PermissionState = "backend-unavailable"
		diagnostic.Diagnostic = "interface exists; this binary has no live capture backend"
		return diagnostic
	}
	diagnostic.OpenAttempted = true
	if err := probe(interfaceName); err != nil {
		if capturePermissionDenied(err) {
			diagnostic.PermissionState = "denied"
			diagnostic.Diagnostic = "interface exists; current process cannot open it for capture: " + err.Error()
		} else {
			diagnostic.PermissionState = "open-failed"
			diagnostic.Diagnostic = "interface exists but the live backend could not open it: " + err.Error()
		}
		return diagnostic
	}
	diagnostic.OpenSucceeded = true
	diagnostic.PermissionState = "verified"
	diagnostic.Diagnostic = "interface exists and an actual capture open/close probe succeeded"
	return diagnostic
}

func capturePermissionDenied(err error) bool {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "permission denied") || strings.Contains(message, "operation not permitted") || strings.Contains(message, "not authorized")
}
