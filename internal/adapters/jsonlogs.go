package adapters

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const maximumAdapterEventBytes = 1 << 20

type Options struct {
	SensorID string
	Version  string
}

type ZeekConnection struct {
	Timestamp          float64 `json:"ts"`
	UID                string  `json:"uid"`
	SourceIP           string  `json:"id.orig_h"`
	SourcePort         uint16  `json:"id.orig_p"`
	DestinationIP      string  `json:"id.resp_h"`
	DestinationPort    uint16  `json:"id.resp_p"`
	Protocol           string  `json:"proto"`
	Duration           float64 `json:"duration"`
	SourceBytes        uint64  `json:"orig_bytes"`
	DestinationBytes   uint64  `json:"resp_bytes"`
	SourcePackets      uint64  `json:"orig_pkts"`
	DestinationPackets uint64  `json:"resp_pkts"`
	CommunityID        string  `json:"community_id"`
}

type SuricataEvent struct {
	Timestamp       string `json:"timestamp"`
	EventType       string `json:"event_type"`
	FlowID          uint64 `json:"flow_id"`
	SourceIP        string `json:"src_ip"`
	SourcePort      uint16 `json:"src_port"`
	DestinationIP   string `json:"dest_ip"`
	DestinationPort uint16 `json:"dest_port"`
	Protocol        string `json:"proto"`
	CommunityID     string `json:"community_id"`
	Flow            struct {
		PacketsToServer uint64 `json:"pkts_toserver"`
		PacketsToClient uint64 `json:"pkts_toclient"`
		BytesToServer   uint64 `json:"bytes_toserver"`
		BytesToClient   uint64 `json:"bytes_toclient"`
	} `json:"flow"`
}

// ParseZeekConnection accepts Zeek's JSON conn.log representation. Unknown
// fields are deliberately tolerated so minor Zeek additions remain compatible.
func ParseZeekConnection(raw []byte, options Options) (contracts.Event, error) {
	if err := validateRaw(raw, options); err != nil {
		return contracts.Event{}, err
	}
	var record ZeekConnection
	if err := json.Unmarshal(raw, &record); err != nil {
		return contracts.Event{}, fmt.Errorf("decode Zeek JSON: %w", err)
	}
	if record.UID == "" || record.Timestamp <= 0 {
		return contracts.Event{}, errors.New("Zeek connection requires uid and positive ts")
	}
	return normalizedFlow(options, "zeek", record.UID, time.Unix(0, int64(record.Timestamp*float64(time.Second))).UTC(), record.SourceIP, record.DestinationIP, record.SourcePort, record.DestinationPort, record.Protocol, record.SourcePackets+record.DestinationPackets, record.SourceBytes+record.DestinationBytes, record.CommunityID, map[string]any{"duration_seconds": record.Duration, "packets_originator": record.SourcePackets, "packets_responder": record.DestinationPackets, "bytes_originator": record.SourceBytes, "bytes_responder": record.DestinationBytes})
}

// ParseSuricataFlow accepts EVE flow events and rejects other event types rather
// than assuming every EVE producer has every event category enabled.
func ParseSuricataFlow(raw []byte, options Options) (contracts.Event, error) {
	if err := validateRaw(raw, options); err != nil {
		return contracts.Event{}, err
	}
	var record SuricataEvent
	if err := json.Unmarshal(raw, &record); err != nil {
		return contracts.Event{}, fmt.Errorf("decode Suricata EVE JSON: %w", err)
	}
	if record.EventType != "flow" || record.FlowID == 0 {
		return contracts.Event{}, errors.New("Suricata adapter accepts event_type=flow with a nonzero flow_id")
	}
	observedAt, err := time.Parse(time.RFC3339Nano, record.Timestamp)
	if err != nil {
		return contracts.Event{}, fmt.Errorf("parse Suricata timestamp: %w", err)
	}
	return normalizedFlow(options, "suricata", fmt.Sprint(record.FlowID), observedAt.UTC(), record.SourceIP, record.DestinationIP, record.SourcePort, record.DestinationPort, strings.ToLower(record.Protocol), record.Flow.PacketsToServer+record.Flow.PacketsToClient, record.Flow.BytesToServer+record.Flow.BytesToClient, record.CommunityID, map[string]any{"packets_to_server": record.Flow.PacketsToServer, "packets_to_client": record.Flow.PacketsToClient, "bytes_to_server": record.Flow.BytesToServer, "bytes_to_client": record.Flow.BytesToClient})
}

func normalizedFlow(options Options, source, nativeID string, observedAt time.Time, sourceIP, destinationIP string, sourcePort, destinationPort uint16, protocol string, packets, bytes uint64, communityID string, metadata map[string]any) (contracts.Event, error) {
	if net.ParseIP(sourceIP) == nil || net.ParseIP(destinationIP) == nil || sourcePort == 0 || destinationPort == 0 || (protocol != "tcp" && protocol != "udp" && protocol != "icmp" && protocol != "icmpv6") {
		return contracts.Event{}, errors.New("adapter flow has invalid endpoints or protocol")
	}
	version := options.Version
	if version == "" {
		version = "unknown"
	}
	digest := sha256.Sum256([]byte(source + "|" + nativeID + "|" + observedAt.Format(time.RFC3339Nano)))
	id := hex.EncodeToString(digest[:16])
	metadata["adapter"] = source
	metadata["adapter_version"] = version
	if communityID != "" {
		metadata["community_flow_id"] = communityID
	}
	ipVersion := 4
	if strings.Contains(sourceIP, ":") {
		ipVersion = 6
	}
	return contracts.Event{SchemaVersion: contracts.SchemaVersion, EventID: "evt-adapter-" + id, IdempotencyKey: options.SensorID + ":" + source + ":" + nativeID, SensorID: options.SensorID, Kind: contracts.EventNetworkObservation, ObservedAt: observedAt, IPVersion: ipVersion, Transport: protocol, Source: contracts.Endpoint{IP: sourceIP, Port: sourcePort}, Destination: contracts.Endpoint{IP: destinationIP, Port: destinationPort}, Packets: packets, Bytes: bytes, Direction: classifyDirection(sourceIP, destinationIP), Observation: source + "-json/v1", Evidence: []contracts.Evidence{{ID: "evidence-adapter-" + id, Source: source, Summary: "Normalized metadata from an external network telemetry adapter; no payload was retained", Confidence: 0.95}}, Metadata: metadata}, nil
}

func validateRaw(raw []byte, options Options) error {
	if options.SensorID == "" {
		return errors.New("adapter sensor_id is required")
	}
	if len(raw) == 0 || len(raw) > maximumAdapterEventBytes {
		return fmt.Errorf("adapter event size must be between 1 and %d bytes", maximumAdapterEventBytes)
	}
	return nil
}

func classifyDirection(source, destination string) string {
	sourceIP, destinationIP := net.ParseIP(source), net.ParseIP(destination)
	sourceLocal, destinationLocal := isLocal(sourceIP), isLocal(destinationIP)
	switch {
	case sourceLocal && destinationLocal:
		return "east-west"
	case sourceLocal:
		return "outbound"
	case destinationLocal:
		return "inbound"
	default:
		return "external"
	}
}

func isLocal(ip net.IP) bool {
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}
