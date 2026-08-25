package command

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/isaiahneal/overwatch/internal/capture"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestHostLocalCoverageStatesExpectedVisibilityAndBlindSpots(t *testing.T) {
	expected, blindSpots := networkCoverageSemantics("host-local")
	if !reflect.DeepEqual(expected, []string{"traffic to and from this host", "relevant broadcast traffic", "relevant multicast traffic"}) {
		t.Fatalf("expected visibility=%v", expected)
	}
	if !reflect.DeepEqual(blindSpots, []string{"unicast traffic between other LAN devices", "other devices' internet traffic"}) {
		t.Fatalf("blind spots=%v", blindSpots)
	}
}

func TestConfiguredSensorCoverageIsTypedAndCapabilitiesAreStable(t *testing.T) {
	cfg := config.Default()
	cfg.Sensor.CoverageMode = "host-local"
	cfg.Adapters.Suricata.Enabled = true
	cfg.Adapters.Zeek.Enabled = false
	cfg.HostIntelligence.Enabled = true
	cfg.Capture.Promiscuous = true
	status := configuredSensorCoverage(cfg, capture.Capability{Available: true})
	if status.CoverageMode != contracts.CoverageHostLocal || len(status.ExpectedVisibility) == 0 || len(status.BlindSpots) == 0 {
		t.Fatalf("coverage status=%+v", status)
	}
	want := []contracts.SensorCapability{
		contracts.CapabilityARPObservation,
		contracts.CapabilityDHCPObservation,
		contracts.CapabilityDNSObservation,
		contracts.CapabilityHostInspection,
		contracts.CapabilityLivePacketCapture,
		contracts.CapabilityPCAPReplay,
		contracts.CapabilityPromiscuousCapture,
		contracts.CapabilitySuricataImport,
		contracts.CapabilityTLSSNI,
	}
	if !reflect.DeepEqual(status.Capabilities, want) {
		t.Fatalf("capabilities=%v want=%v", status.Capabilities, want)
	}
}

func TestEffectiveCoverageAndRuntimeCapabilitiesFollowInput(t *testing.T) {
	cfg := config.Default()
	capability := capture.Capability{Available: true}
	if got := effectiveCoverageMode(cfg.Sensor.CoverageMode, "pcap"); got != contracts.CoveragePCAPReplay {
		t.Fatalf("pcap coverage=%s", got)
	}
	if got := effectiveCoverageMode(cfg.Sensor.CoverageMode, "suricata"); got != contracts.CoverageAdapterImport {
		t.Fatalf("adapter coverage=%s", got)
	}
	if got := effectiveCoverageMode(cfg.Sensor.CoverageMode, "suricata-follow"); got != contracts.CoverageAdapterImport {
		t.Fatalf("follow adapter coverage=%s", got)
	}
	got := runtimeSensorCapabilities(cfg, capability, "zeek", false)
	if !reflect.DeepEqual(got, []contracts.SensorCapability{contracts.CapabilityZeekImport}) {
		t.Fatalf("Zeek runtime capabilities=%v", got)
	}
}

func TestEveryCoverageModeHasHonestSemantics(t *testing.T) {
	for _, mode := range []contracts.CoverageMode{
		contracts.CoverageHostLocal,
		contracts.CoverageGateway,
		contracts.CoverageBridge,
		contracts.CoverageMirrorPort,
		contracts.CoveragePCAPReplay,
		contracts.CoverageAdapterImport,
		contracts.CoverageUnknown,
	} {
		expected, blindSpots := networkCoverageSemantics(string(mode))
		if len(expected) == 0 || len(blindSpots) == 0 {
			t.Fatalf("coverage mode %s lacks honest semantics", mode)
		}
	}
}

func TestSensorStatusPrintsCoverageCapabilitiesAndBlindSpots(t *testing.T) {
	cfg := config.Default()
	cfg.Sensor.SpoolDirectory = t.TempDir()
	var stdout, stderr bytes.Buffer
	environment := Environment{Stdout: &stdout, Stderr: &stderr}
	if status := runSensorCommand(context.Background(), environment, cfg, []string{"status"}, false); status != ExitOK {
		t.Fatalf("status=%d stderr=%s", status, stderr.String())
	}
	for _, expected := range []string{"Coverage: Host-local", "Expected visibility:", "Not reliably visible:", "Capabilities:"} {
		if !strings.Contains(stdout.String(), expected) {
			t.Fatalf("status output lacks %q:\n%s", expected, stdout.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if status := runSensorCommand(context.Background(), environment, cfg, []string{"status"}, true); status != ExitOK {
		t.Fatalf("JSON status=%d stderr=%s", status, stderr.String())
	}
	var result struct {
		CoverageMode       contracts.CoverageMode       `json:"coverage_mode"`
		ExpectedVisibility []string                     `json:"expected_visibility"`
		BlindSpots         []string                     `json:"blind_spots"`
		Capabilities       []contracts.SensorCapability `json:"capabilities"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.CoverageMode != contracts.CoverageHostLocal || len(result.ExpectedVisibility) == 0 || len(result.BlindSpots) == 0 || len(result.Capabilities) == 0 {
		t.Fatalf("JSON coverage status=%+v", result)
	}
}
