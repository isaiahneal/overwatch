package contracts

import "time"

const SchemaVersion = 1

type CoverageMode string

const (
	CoverageHostLocal     CoverageMode = "host-local"
	CoverageGateway       CoverageMode = "gateway"
	CoverageBridge        CoverageMode = "bridge"
	CoverageMirrorPort    CoverageMode = "mirror-port"
	CoveragePCAPReplay    CoverageMode = "pcap-replay"
	CoverageAdapterImport CoverageMode = "adapter-import"
	CoverageUnknown       CoverageMode = "unknown"
)

func (mode CoverageMode) Valid() bool {
	switch mode {
	case CoverageHostLocal, CoverageGateway, CoverageBridge, CoverageMirrorPort, CoveragePCAPReplay, CoverageAdapterImport, CoverageUnknown:
		return true
	default:
		return false
	}
}

type SensorCapability string

const (
	CapabilityLivePacketCapture  SensorCapability = "live-packet-capture"
	CapabilityPromiscuousCapture SensorCapability = "promiscuous-capture"
	CapabilityPCAPReplay         SensorCapability = "pcap-replay"
	CapabilitySuricataImport     SensorCapability = "suricata-import"
	CapabilityZeekImport         SensorCapability = "zeek-import"
	CapabilityHostInspection     SensorCapability = "host-inspection"
	CapabilityARPObservation     SensorCapability = "arp-observation"
	CapabilityDHCPObservation    SensorCapability = "dhcp-observation"
	CapabilityDNSObservation     SensorCapability = "dns-observation"
	CapabilityTLSSNI             SensorCapability = "tls-sni"
	CapabilityProcessAttribution SensorCapability = "process-attribution"
)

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
	CaptureState            string             `json:"capture_state"`
	CoverageMode            CoverageMode       `json:"coverage_mode"`
	Capabilities            []SensorCapability `json:"capabilities"`
	PacketRate              float64            `json:"packet_rate"`
	PacketDrops             uint64             `json:"packet_drops"`
	DecodeFailures          uint64             `json:"decode_failures"`
	FlowTableEntries        int                `json:"flow_table_entries"`
	FlowTableCapacity       int                `json:"flow_table_capacity"`
	CapacityFlowFlushes     uint64             `json:"capacity_flow_flushes"`
	EventQueueEntries       int                `json:"event_queue_entries"`
	EventQueueCapacity      int                `json:"event_queue_capacity"`
	SpoolBytes              int64              `json:"spool_bytes"`
	SpoolCapacityBytes      int64              `json:"spool_capacity_bytes"`
	SpoolRejectedEvents     uint64             `json:"spool_rejected_events"`
	LastSuccessfulDelivery  *time.Time         `json:"last_successful_delivery,omitempty"`
	CaptureToIngestionLagMS int64              `json:"capture_to_ingestion_lag_ms"`
	ClockDriftMS            int64              `json:"clock_drift_ms"`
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
	SchemaVersion   int              `json:"schema_version"`
	EventID         string           `json:"event_id"`
	IdempotencyKey  string           `json:"idempotency_key"`
	SensorID        string           `json:"sensor_id"`
	Kind            EventKind        `json:"kind"`
	ObservedAt      time.Time        `json:"observed_at"`
	Interface       string           `json:"interface,omitempty"`
	VLAN            int              `json:"vlan,omitempty"`
	IPVersion       int              `json:"ip_version,omitempty"`
	Transport       string           `json:"transport,omitempty"`
	Source          Endpoint         `json:"source"`
	Destination     Endpoint         `json:"destination"`
	Packets         uint64           `json:"packets,omitempty"`
	Bytes           uint64           `json:"bytes,omitempty"`
	TCPFlags        uint16           `json:"tcp_flags,omitempty"`
	Direction       string           `json:"direction,omitempty"`
	Observation     string           `json:"observation_source"`
	CommunityID     string           `json:"community_id,omitempty"`
	JA4             string           `json:"ja4,omitempty"`
	Partial         bool             `json:"partial,omitempty"`
	CaptureComplete bool             `json:"capture_complete,omitempty"`
	FlushReason     string           `json:"flush_reason,omitempty"`
	Service         *Service         `json:"service,omitempty"`
	Health          *SensorHealth    `json:"health,omitempty"`
	Host            *HostObservation `json:"host,omitempty"`
	Evidence        []Evidence       `json:"evidence"`
	Metadata        map[string]any   `json:"metadata,omitempty"`
}

type Asset struct {
	ID                 string     `json:"id"`
	DisplayName        string     `json:"display_name"`
	UserLabel          string     `json:"user_label,omitempty"`
	DeviceType         string     `json:"device_type"`
	Role               string     `json:"role"`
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
	ID                    string                  `json:"id"`
	SensorID              string                  `json:"sensor_id"`
	Protocol              string                  `json:"protocol"`
	SourceIP              string                  `json:"source_ip"`
	SourcePort            uint16                  `json:"source_port"`
	DestinationIP         string                  `json:"destination_ip"`
	DestinationPort       uint16                  `json:"destination_port"`
	PacketsForward        uint64                  `json:"packets_forward"`
	PacketsReverse        uint64                  `json:"packets_reverse"`
	BytesForward          uint64                  `json:"bytes_forward"`
	BytesReverse          uint64                  `json:"bytes_reverse"`
	FirstSeen             time.Time               `json:"first_seen"`
	LastSeen              time.Time               `json:"last_seen"`
	Direction             string                  `json:"direction"`
	InitiatorIP           string                  `json:"initiator_ip"`
	InitiatorPort         uint16                  `json:"initiator_port"`
	ResponderIP           string                  `json:"responder_ip"`
	ResponderPort         uint16                  `json:"responder_port"`
	InitiatorPackets      uint64                  `json:"initiator_packets"`
	ResponderPackets      uint64                  `json:"responder_packets"`
	InitiatorBytes        uint64                  `json:"initiator_bytes"`
	ResponderBytes        uint64                  `json:"responder_bytes"`
	InitiatorInferred     bool                    `json:"initiator_inferred"`
	Initiator             FlowEndpoint            `json:"initiator"`
	Responder             FlowEndpoint            `json:"responder"`
	Intelligence          []TrafficClassification `json:"intelligence"`
	CommunityID           string                  `json:"community_id,omitempty"`
	Partial               bool                    `json:"partial"`
	CaptureComplete       bool                    `json:"capture_complete"`
	FlushReason           string                  `json:"flush_reason,omitempty"`
	Attributions          []DomainAttribution     `json:"domain_attributions"`
	AttributionStatus     string                  `json:"domain_attribution_status"`
	AttributionReason     string                  `json:"domain_attribution_reason"`
	AttributionCandidates int                     `json:"domain_attribution_candidates"`
	Enrichment            FlowEnrichment          `json:"enrichment"`
}

type DomainAttribution struct {
	ID                string     `json:"id"`
	Domain            string     `json:"domain"`
	NormalizedDomain  string     `json:"normalized_domain"`
	PublicSuffix      string     `json:"public_suffix,omitempty"`
	RegistrableDomain string     `json:"registrable_domain,omitempty"`
	Subdomain         string     `json:"subdomain,omitempty"`
	ResolvedIP        string     `json:"resolved_ip"`
	ClientIP          string     `json:"client_ip,omitempty"`
	ResolutionTime    *time.Time `json:"resolution_time,omitempty"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	FlowTime          time.Time  `json:"flow_time"`
	Source            string     `json:"source"`
	Confidence        float64    `json:"confidence"`
	Basis             string     `json:"basis"`
	Selected          bool       `json:"selected"`
	SharedDestination bool       `json:"shared_destination"`
}

type FlowEnrichment struct {
	EndpointIP      string  `json:"endpoint_ip,omitempty"`
	ASN             uint64  `json:"asn,omitempty"`
	ASNOrganization string  `json:"asn_organization,omitempty"`
	NetworkPrefix   string  `json:"network_prefix,omitempty"`
	CloudProvider   string  `json:"cloud_provider,omitempty"`
	CloudService    string  `json:"cloud_service,omitempty"`
	CloudRegion     string  `json:"cloud_region,omitempty"`
	SourceDataset   string  `json:"source_dataset,omitempty"`
	DatasetVersion  string  `json:"dataset_version,omitempty"`
	Confidence      float64 `json:"confidence,omitempty"`
	MatchBasis      string  `json:"match_basis,omitempty"`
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
	ScannerBackend   string         `json:"scanner_backend"`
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
	ID                         string             `json:"id"`
	Name                       string             `json:"name"`
	Version                    string             `json:"version"`
	Host                       string             `json:"host"`
	CaptureState               string             `json:"capture_state"`
	LastHeartbeat              *time.Time         `json:"last_heartbeat,omitempty"`
	PacketRate                 float64            `json:"packet_rate"`
	PacketDrops                uint64             `json:"packet_drops"`
	SpoolBytes                 int64              `json:"spool_bytes"`
	ClockDriftMS               int64              `json:"clock_drift_ms"`
	HostMonitorState           string             `json:"host_monitor_state"`
	LastHostScan               *time.Time         `json:"last_host_scan,omitempty"`
	HostProcessesInspected     int                `json:"host_processes_inspected"`
	HostFilesInspected         int                `json:"host_files_inspected"`
	HostMemoryRegionsInspected int                `json:"host_memory_regions_inspected"`
	HostCoverage               []string           `json:"host_coverage"`
	CoverageMode               CoverageMode       `json:"coverage_mode"`
	Capabilities               []SensorCapability `json:"capabilities"`
	ExpectedVisibility         []string           `json:"expected_visibility"`
	BlindSpots                 []string           `json:"blind_spots"`
	FlowTableEntries           int                `json:"flow_table_entries"`
	FlowTableCapacity          int                `json:"flow_table_capacity"`
	FlowTableUtilization       float64            `json:"flow_table_utilization"`
	CapacityFlowFlushes        uint64             `json:"capacity_flow_flushes"`
	DecodeFailures             uint64             `json:"decode_failures"`
	EventQueueEntries          int                `json:"event_queue_entries"`
	EventQueueCapacity         int                `json:"event_queue_capacity"`
	EventQueueUtilization      float64            `json:"event_queue_utilization"`
	SpoolCapacityBytes         int64              `json:"spool_capacity_bytes"`
	SpoolUtilization           float64            `json:"spool_utilization"`
	SpoolRejectedEvents        uint64             `json:"spool_rejected_events"`
	LastSuccessfulDelivery     *time.Time         `json:"last_successful_delivery,omitempty"`
	CaptureToIngestionLagMS    int64              `json:"capture_to_ingestion_lag_ms"`
}

type ScoreComponent struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
	Reason string `json:"reason"`
}

type InvestigationEvidence struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	ResourceID string         `json:"resource_id,omitempty"`
	Summary    string         `json:"summary"`
	Confidence float64        `json:"confidence"`
	Source     string         `json:"source"`
	Metadata   map[string]any `json:"metadata"`
	ObservedAt time.Time      `json:"observed_at"`
}

type Investigation struct {
	ID                 string                  `json:"id"`
	Title              string                  `json:"title"`
	Status             string                  `json:"status"`
	RiskScore          int                     `json:"risk_score"`
	Confidence         float64                 `json:"confidence"`
	PrimaryAssetID     string                  `json:"primary_asset_id,omitempty"`
	PrimaryAssetName   string                  `json:"primary_asset_name,omitempty"`
	PrimaryDestination string                  `json:"primary_destination,omitempty"`
	FirstSeen          time.Time               `json:"first_seen"`
	LastSeen           time.Time               `json:"last_seen"`
	OccurrenceCount    int                     `json:"occurrence_count"`
	CorrelationKey     string                  `json:"correlation_key"`
	Summary            string                  `json:"summary"`
	ScoreBreakdown     []ScoreComponent        `json:"score_breakdown"`
	EvidenceCount      int                     `json:"evidence_count"`
	Suppressed         bool                    `json:"suppressed"`
	SupportingEvidence []InvestigationEvidence `json:"supporting_evidence"`
	RecommendedActions []string                `json:"recommended_actions"`
}

type TimelineEntry struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	Title      string         `json:"title"`
	Summary    string         `json:"summary"`
	OccurredAt time.Time      `json:"occurred_at"`
	Confidence *float64       `json:"confidence,omitempty"`
	Source     string         `json:"source"`
	ResourceID string         `json:"resource_id,omitempty"`
	Metadata   map[string]any `json:"metadata"`
}

type SearchResult struct {
	Type       string     `json:"type"`
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Subtitle   string     `json:"subtitle,omitempty"`
	Route      string     `json:"route"`
	OccurredAt *time.Time `json:"occurred_at,omitempty"`
}

type Suppression struct {
	ID            string     `json:"id"`
	Scope         string     `json:"scope"`
	MatchValue    string     `json:"match_value"`
	Reason        string     `json:"reason"`
	Actor         string     `json:"actor"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	Enabled       bool       `json:"enabled"`
	LastMatchedAt *time.Time `json:"last_matched_at,omitempty"`
	MatchCount    uint64     `json:"match_count"`
	// ConfirmedPermanent is write-only operator intent for broad suppressions.
	ConfirmedPermanent bool `json:"-"`
}

type ScanDifference struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	Address    string         `json:"address,omitempty"`
	AssetID    string         `json:"asset_id,omitempty"`
	Summary    string         `json:"summary"`
	Before     map[string]any `json:"before"`
	After      map[string]any `json:"after"`
	ObservedAt time.Time      `json:"observed_at"`
}

type ScanDiff struct {
	ScanID         string           `json:"scan_id"`
	PreviousScanID string           `json:"previous_scan_id,omitempty"`
	Items          []ScanDifference `json:"items"`
}

type DatasetState struct {
	Name              string     `json:"name"`
	Type              string     `json:"type"`
	Source            string     `json:"source"`
	LocalPath         string     `json:"local_path"`
	Format            string     `json:"format"`
	Version           string     `json:"version,omitempty"`
	Checksum          string     `json:"checksum,omitempty"`
	DownloadedAt      *time.Time `json:"downloaded_at,omitempty"`
	ImportedAt        *time.Time `json:"imported_at,omitempty"`
	LastValidatedAt   *time.Time `json:"last_validated_at,omitempty"`
	LastUpdateAttempt *time.Time `json:"last_update_attempt,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	Stale             bool       `json:"stale"`
	RecordCount       *int64     `json:"record_count,omitempty"`
	Valid             bool       `json:"valid"`
}

type PrivacyProvider struct {
	Provider   string  `json:"provider"`
	Category   string  `json:"category"`
	Flows      int     `json:"flows"`
	Bytes      uint64  `json:"bytes"`
	Confidence float64 `json:"confidence"`
	Basis      string  `json:"basis"`
}

type PrivacyAsset struct {
	AssetID   string `json:"asset_id"`
	AssetName string `json:"asset_name"`
	Flows     int    `json:"flows"`
	Bytes     uint64 `json:"bytes"`
}

type PrivacyTrend struct {
	Timestamp time.Time `json:"timestamp"`
	Category  string    `json:"category"`
	Flows     int       `json:"flows"`
	Bytes     uint64    `json:"bytes"`
}

type PrivacySummary struct {
	GeneratedAt time.Time         `json:"generated_at"`
	Providers   []PrivacyProvider `json:"providers"`
	ByAsset     []PrivacyAsset    `json:"by_asset"`
	Trends      []PrivacyTrend    `json:"trends"`
}

type AuthSession struct {
	Enabled       bool       `json:"enabled"`
	Authenticated bool       `json:"authenticated"`
	Actor         string     `json:"actor,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	CSRFToken     string     `json:"csrf_token,omitempty"`
}

type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}
