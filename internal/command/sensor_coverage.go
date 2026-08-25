package command

import (
	"sort"
	"strings"

	"github.com/isaiahneal/overwatch/internal/capture"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type sensorCoverageStatus struct {
	CoverageMode       contracts.CoverageMode       `json:"coverage_mode"`
	ExpectedVisibility []string                     `json:"expected_visibility"`
	BlindSpots         []string                     `json:"blind_spots"`
	Capabilities       []contracts.SensorCapability `json:"capabilities"`
}

func configuredSensorCoverage(cfg config.Config, capability capture.Capability) sensorCoverageStatus {
	mode := contracts.CoverageMode(cfg.Sensor.CoverageMode)
	if !mode.Valid() {
		mode = contracts.CoverageUnknown
	}
	expected, blindSpots := networkCoverageSemantics(string(mode))
	return sensorCoverageStatus{
		CoverageMode:       mode,
		ExpectedVisibility: expected,
		BlindSpots:         blindSpots,
		Capabilities:       configuredSensorCapabilities(cfg, capability),
	}
}

func configuredSensorCapabilities(cfg config.Config, capability capture.Capability) []contracts.SensorCapability {
	values := []contracts.SensorCapability{
		contracts.CapabilityPCAPReplay,
		contracts.CapabilityARPObservation,
		contracts.CapabilityDHCPObservation,
		contracts.CapabilityDNSObservation,
		contracts.CapabilityTLSSNI,
	}
	if capability.Available {
		values = append(values, contracts.CapabilityLivePacketCapture)
		if cfg.Capture.Promiscuous {
			values = append(values, contracts.CapabilityPromiscuousCapture)
		}
	}
	if cfg.Adapters.Suricata.Enabled {
		values = append(values, contracts.CapabilitySuricataImport)
	}
	if cfg.Adapters.Zeek.Enabled {
		values = append(values, contracts.CapabilityZeekImport)
	}
	if cfg.HostIntelligence.Enabled {
		values = append(values, contracts.CapabilityHostInspection)
	}
	return normalizeCapabilities(values)
}

func runtimeSensorCapabilities(cfg config.Config, capability capture.Capability, input string, hostMonitor bool) []contracts.SensorCapability {
	values := []contracts.SensorCapability{}
	switch input {
	case "pcap":
		values = append(values,
			contracts.CapabilityPCAPReplay,
			contracts.CapabilityARPObservation,
			contracts.CapabilityDHCPObservation,
			contracts.CapabilityDNSObservation,
			contracts.CapabilityTLSSNI,
		)
	case "live":
		if capability.Available {
			values = append(values,
				contracts.CapabilityLivePacketCapture,
				contracts.CapabilityARPObservation,
				contracts.CapabilityDHCPObservation,
				contracts.CapabilityDNSObservation,
				contracts.CapabilityTLSSNI,
			)
			if cfg.Capture.Promiscuous {
				values = append(values, contracts.CapabilityPromiscuousCapture)
			}
		}
	case "suricata", "suricata-follow":
		values = append(values,
			contracts.CapabilitySuricataImport,
			contracts.CapabilityDHCPObservation,
			contracts.CapabilityDNSObservation,
			contracts.CapabilityTLSSNI,
		)
	case "zeek":
		values = append(values, contracts.CapabilityZeekImport)
	}
	if hostMonitor {
		values = append(values, contracts.CapabilityHostInspection)
	}
	return normalizeCapabilities(values)
}

func normalizeCapabilities(values []contracts.SensorCapability) []contracts.SensorCapability {
	seen := map[contracts.SensorCapability]bool{}
	result := make([]contracts.SensorCapability, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

func effectiveCoverageMode(configured string, input string) contracts.CoverageMode {
	switch input {
	case "host-only":
		return contracts.CoverageUnknown
	case "pcap":
		return contracts.CoveragePCAPReplay
	case "suricata", "suricata-follow", "zeek":
		return contracts.CoverageAdapterImport
	}
	mode := contracts.CoverageMode(configured)
	if !mode.Valid() {
		return contracts.CoverageUnknown
	}
	return mode
}

func coverageModeLabel(mode contracts.CoverageMode) string {
	value := string(mode)
	if value == "" {
		return value
	}
	return strings.ToUpper(value[:1]) + value[1:]
}

func networkCoverageSemantics(mode string) (expected, blindSpots []string) {
	switch contracts.CoverageMode(mode) {
	case contracts.CoverageHostLocal:
		return []string{
			"traffic to and from this host",
			"relevant broadcast traffic",
			"relevant multicast traffic",
		}, []string{
			"unicast traffic between other LAN devices",
			"other devices' internet traffic",
		}
	case contracts.CoverageGateway:
		return []string{
			"traffic routed through this gateway",
			"relevant broadcast and multicast traffic visible to this interface",
		}, []string{
			"same-segment traffic that does not traverse this gateway",
			"encrypted protocol contents",
		}
	case contracts.CoverageBridge:
		return []string{
			"traffic traversing the monitored bridge",
			"broadcast and multicast traffic traversing the bridge",
		}, []string{
			"traffic outside the bridge path",
			"encrypted protocol contents",
		}
	case contracts.CoverageMirrorPort:
		return []string{
			"traffic selected by the switch mirror configuration",
		}, []string{
			"traffic omitted, dropped, or oversubscribed by the mirror configuration",
			"encrypted protocol contents",
		}
	case contracts.CoveragePCAPReplay:
		return []string{"metadata present in the imported packet capture"}, []string{
			"traffic outside the capture time range and capture point",
			"payload or protocol facts absent from the capture",
		}
	case contracts.CoverageAdapterImport:
		return []string{"metadata emitted by the configured adapter source"}, []string{
			"event types disabled or omitted by the source",
			"traffic outside the source's observation point",
		}
	default:
		return []string{"visibility has not been characterized"}, []string{
			"network coverage is unknown until placement is configured",
		}
	}
}
