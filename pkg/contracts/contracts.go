package contracts

import "time"

const SchemaVersion = 1

type EventKind string

const (
	EventNetworkObservation EventKind = "network.observation"
	EventServiceObservation EventKind = "service.observation"
	EventSensorHealth       EventKind = "sensor.health"
	EventHostObservation    EventKind = "host.observation"
)

type Evidence struct {
	ID         string  `json:"id"`
	Source     string  `json:"source"`
	Summary    string  `json:"summary"`
	Confidence float64 `json:"confidence"`
}

type Endpoint struct {
	MAC      string `json:"mac,omitempty"`
	IP       string `json:"ip,omitempty"`
	Port     uint16 `json:"port,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

type Service struct {
	Port       uint16 `json:"port"`
	Protocol   string `json:"protocol"`
	Name       string `json:"name"`
	Product    string `json:"product,omitempty"`
	Version    string `json:"version,omitempty"`
	ExtraInfo  string `json:"extra_info,omitempty"`
	Confidence int    `json:"confidence,omitempty"`
}

type SensorHealth struct {
	CaptureState string  `json:"capture_state"`
	PacketRate   float64 `json:"packet_rate"`
	PacketDrops  uint64  `json:"packet_drops"`
	SpoolBytes   int64   `json:"spool_bytes"`
	ClockDriftMS int64   `json:"clock_drift_ms"`
}

// HostObservation contains bounded host metadata only. Process arguments and
// file contents are deliberately excluded from the sensor contract.
type HostObservation struct {
	Type          string   `json:"type"`
	Subject       string   `json:"subject"`
	PID           int      `json:"pid,omitempty"`
	ParentPID     int      `json:"parent_pid,omitempty"`
	UID           int      `json:"uid,omitempty"`
	Username      string   `json:"username,omitempty"`
	Executable    string   `json:"executable,omitempty"`
	Path          string   `json:"path,omitempty"`
	SHA256        string   `json:"sha256,omitempty"`
	Indicators    []string `json:"indicators"`
	Coverage      []string `json:"coverage,omitempty"`
	ProcessesSeen int      `json:"processes_seen,omitempty"`
	FilesSeen     int      `json:"files_seen,omitempty"`
	MemoryRegions int      `json:"memory_regions_seen,omitempty"`
}

type Event struct {
	SchemaVersion  int              `json:"schema_version"`
	EventID        string           `json:"event_id"`
	IdempotencyKey string           `json:"idempotency_key"`
	SensorID       string           `json:"sensor_id"`
	Kind           EventKind        `json:"kind"`
	ObservedAt     time.Time        `json:"observed_at"`
	Interface      string           `json:"interface,omitempty"`
	VLAN           int              `json:"vlan,omitempty"`
	IPVersion      int              `json:"ip_version,omitempty"`
	Transport      string           `json:"transport,omitempty"`
	Source         Endpoint         `json:"source"`
	Destination    Endpoint         `json:"destination"`
	Packets        uint64           `json:"packets,omitempty"`
	Bytes          uint64           `json:"bytes,omitempty"`
	TCPFlags       uint16           `json:"tcp_flags,omitempty"`
	Direction      string           `json:"direction,omitempty"`
	Observation    string           `json:"observation_source"`
	Service        *Service         `json:"service,omitempty"`
	Health         *SensorHealth    `json:"health,omitempty"`
	Host           *HostObservation `json:"host,omitempty"`
	Evidence       []Evidence       `json:"evidence"`
	Metadata       map[string]any   `json:"metadata,omitempty"`
}

type Asset struct {
	ID                 string     `json:"id"`
	DisplayName        string     `json:"display_name"`
	UserLabel          string     `json:"user_label,omitempty"`
	DeviceType         string     `json:"device_type"`
	ThisDevice         bool       `json:"this_device"`
	Vendor             string     `json:"vendor,omitempty"`
	IdentityConfidence float64    `json:"identity_confidence"`
	ConfidenceReason   string     `json:"confidence_reason"`
	IdentityEvidence   []Evidence `json:"identity_evidence"`
	FirstSeen          time.Time  `json:"first_seen"`
	LastSeen           time.Time  `json:"last_seen"`
	MACs               []string   `json:"macs"`
	IPs                []string   `json:"ips"`
	Hostnames          []string   `json:"hostnames"`
	Services           []Service  `json:"services"`
	Tags               []string   `json:"tags"`
}

type IdentityAction struct {
	ID            string         `json:"id"`
	Action        string         `json:"action"`
	SourceAssetID string         `json:"source_asset_id"`
	TargetAssetID string         `json:"target_asset_id,omitempty"`
	Actor         string         `json:"actor"`
	Reason        string         `json:"reason"`
	Reversible    map[string]any `json:"reversible_data"`
	OccurredAt    time.Time      `json:"occurred_at"`
}

type Flow struct {
	ID                string                  `json:"id"`
	SensorID          string                  `json:"sensor_id"`
	Protocol          string                  `json:"protocol"`
	SourceIP          string                  `json:"source_ip"`
	SourcePort        uint16                  `json:"source_port"`
	DestinationIP     string                  `json:"destination_ip"`
	DestinationPort   uint16                  `json:"destination_port"`
	PacketsForward    uint64                  `json:"packets_forward"`
	PacketsReverse    uint64                  `json:"packets_reverse"`
	BytesForward      uint64                  `json:"bytes_forward"`
	BytesReverse      uint64                  `json:"bytes_reverse"`
	FirstSeen         time.Time               `json:"first_seen"`
	LastSeen          time.Time               `json:"last_seen"`
	Direction         string                  `json:"direction"`
	InitiatorIP       string                  `json:"initiator_ip"`
	InitiatorPort     uint16                  `json:"initiator_port"`
	ResponderIP       string                  `json:"responder_ip"`
	ResponderPort     uint16                  `json:"responder_port"`
	InitiatorPackets  uint64                  `json:"initiator_packets"`
	ResponderPackets  uint64                  `json:"responder_packets"`
	InitiatorBytes    uint64                  `json:"initiator_bytes"`
	ResponderBytes    uint64                  `json:"responder_bytes"`
	InitiatorInferred bool                    `json:"initiator_inferred"`
	Initiator         FlowEndpoint            `json:"initiator"`
	Responder         FlowEndpoint            `json:"responder"`
	Intelligence      []TrafficClassification `json:"intelligence"`
}

// TrafficClassification is an evidence-backed application or policy label.
// It deliberately describes observed infrastructure rather than packet
// contents: encrypted application activity cannot be reconstructed from a
// domain, address, or port alone.
type TrafficClassification struct {
	Category   string  `json:"category"`
	Service    string  `json:"service"`
	Provider   string  `json:"provider,omitempty"`
	Domain     string  `json:"domain,omitempty"`
	Confidence float64 `json:"confidence"`
	Basis      string  `json:"basis"`
}

type FlowEndpoint struct {
	IP         string      `json:"ip"`
	Port       uint16      `json:"port"`
	AssetID    string      `json:"asset_id,omitempty"`
	Name       string      `json:"name"`
	DeviceType string      `json:"device_type"`
	ThisDevice bool        `json:"this_device"`
	Vendor     string      `json:"vendor,omitempty"`
	Domains    []string    `json:"domains"`
	Local      bool        `json:"local"`
	Geo        GeoLocation `json:"geo"`
}

type GeoLocation struct {
	Scope             string  `json:"scope"`
	City              string  `json:"city,omitempty"`
	Region            string  `json:"region,omitempty"`
	Country           string  `json:"country,omitempty"`
	CountryCode       string  `json:"country_code,omitempty"`
	ContinentCode     string  `json:"continent_code,omitempty"`
	Latitude          float64 `json:"latitude,omitempty"`
	Longitude         float64 `json:"longitude,omitempty"`
	Approximate       bool    `json:"approximate"`
	Source            string  `json:"source,omitempty"`
	DatabaseAvailable bool    `json:"database_available"`
	CountryWatched    bool    `json:"country_watched"`
	WatchlistReason   string  `json:"watchlist_reason,omitempty"`
}

type NetworkSuggestion struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	CIDR      string `json:"cidr"`
}

type Alert struct {
	ID              string         `json:"id"`
	RuleID          string         `json:"rule_id"`
	Title           string         `json:"title"`
	Severity        string         `json:"severity"`
	Confidence      float64        `json:"confidence"`
	Status          string         `json:"status"`
	AssetID         string         `json:"asset_id,omitempty"`
	Why             string         `json:"why"`
	Recommendation  string         `json:"recommendation"`
	Evidence        []Evidence     `json:"evidence"`
	FirstOccurrence time.Time      `json:"first_occurrence"`
	LastOccurrence  time.Time      `json:"last_occurrence"`
	OccurrenceCount int            `json:"occurrence_count"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

type ScanRun struct {
	ID               string         `json:"id"`
	SensorID         string         `json:"sensor_id"`
	Initiator        string         `json:"initiator"`
	Profile          string         `json:"profile"`
	AuthorizedScope  string         `json:"authorized_scope"`
	ActualTargets    []string       `json:"actual_targets"`
	Exclusions       []string       `json:"exclusions"`
	ScannerVersion   string         `json:"scanner_version,omitempty"`
	Status           string         `json:"status"`
	StartedAt        time.Time      `json:"started_at"`
	FinishedAt       *time.Time     `json:"finished_at,omitempty"`
	TargetCount      int            `json:"target_count"`
	BatchCount       int            `json:"batch_count"`
	Discovered       int            `json:"discovered_assets"`
	Warnings         []string       `json:"warnings"`
	Errors           []string       `json:"errors"`
	EffectiveOptions map[string]any `json:"effective_options"`
}

type ScanBatch struct {
	ID         string        `json:"id"`
	ScanID     string        `json:"scan_id"`
	Number     int           `json:"number"`
	Targets    []string      `json:"targets"`
	Status     string        `json:"status"`
	ExitStatus int           `json:"exit_status"`
	Error      string        `json:"error,omitempty"`
	Warnings   []string      `json:"warnings"`
	Runtime    time.Duration `json:"runtime"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at"`
}

type ScanFinding struct {
	ID         string         `json:"id"`
	ScanID     string         `json:"scan_id"`
	BatchID    string         `json:"batch_id"`
	AssetID    string         `json:"asset_id,omitempty"`
	Type       string         `json:"type"`
	Address    string         `json:"address,omitempty"`
	Details    map[string]any `json:"details"`
	ObservedAt time.Time      `json:"observed_at"`
}

type Summary struct {
	ActiveAssets      int       `json:"active_assets"`
	NewAssets         int       `json:"new_assets"`
	OpenAlerts        int       `json:"open_alerts"`
	CriticalAlerts    int       `json:"critical_alerts"`
	RecentScans       int       `json:"recent_scans"`
	SensorPacketDrops uint64    `json:"sensor_packet_drops"`
	GeneratedAt       time.Time `json:"generated_at"`
}

type Sensor struct {
	ID                         string     `json:"id"`
	Name                       string     `json:"name"`
	Version                    string     `json:"version"`
	Host                       string     `json:"host"`
	CaptureState               string     `json:"capture_state"`
	LastHeartbeat              *time.Time `json:"last_heartbeat,omitempty"`
	PacketRate                 float64    `json:"packet_rate"`
	PacketDrops                uint64     `json:"packet_drops"`
	SpoolBytes                 int64      `json:"spool_bytes"`
	ClockDriftMS               int64      `json:"clock_drift_ms"`
	HostMonitorState           string     `json:"host_monitor_state"`
	LastHostScan               *time.Time `json:"last_host_scan,omitempty"`
	HostProcessesInspected     int        `json:"host_processes_inspected"`
	HostFilesInspected         int        `json:"host_files_inspected"`
	HostMemoryRegionsInspected int        `json:"host_memory_regions_inspected"`
	HostCoverage               []string   `json:"host_coverage"`
}

type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}
