// Package foundrylab builds an isolated, privacy-preserving snapshot bundle
// from either the authenticated Overwatch REST API or an explicitly synthetic
// local fixture. It has no database, sensor, or Foundry client dependency.
package foundrylab

import (
	"context"
	"time"
)

const (
	BundleSchemaVersion = "2.0.0"
	PrivacyMode         = "strict"
	PseudonymAlgorithm  = "HMAC-SHA-256"

	SourceKindAuthenticatedREST = "authenticated_rest_api"
	SourceKindSyntheticFixture  = "synthetic_fixture"
	ExportTimeBasisWallClock    = "wall_clock"
	ExportTimeBasisFixtureUpper = "fixture_window_upper_bound"

	DefaultMaxRecords = 100_000
	HardMaxRecords    = 1_000_000
	DefaultMaxBytes   = int64(256 << 20)
	HardMaxBytes      = int64(1 << 30)
)

// Source is the narrow read-only input contract. The live command adapter uses
// Overwatch's authenticated REST client; the offline evaluator uses only an
// explicitly synthetic in-memory fixture. Paths are canonical /api/v1 paths.
type Source interface {
	GetJSON(context.Context, string, any) error
	GetBytes(context.Context, string, int64) ([]byte, error)
}

type Options struct {
	OutputDir    string
	From         time.Time
	To           time.Time
	PseudonymKey []byte
	AllowPartial bool
	Force        bool
	MaxRecords   int
	MaxBytes     int64
	Now          func() time.Time
	ExportID     string
	// validateStagedBundle is reserved for package-owned offline sources that
	// need additional fail-closed checks before the atomic install step.
	validateStagedBundle func(string) error
	// sourceKind is package-owned provenance. Callers of the public REST export
	// cannot relabel their source; the offline fixture exporter sets it itself.
	sourceKind string
	// exportTimeBasis is package-owned provenance. Live exports use wall-clock
	// timestamps; deterministic fixtures use their declared upper window bound.
	exportTimeBasis string
}

type Report struct {
	ExportID        string         `json:"export_id"`
	RequestedFrom   string         `json:"requested_from"`
	RequestedTo     string         `json:"requested_to"`
	SourceKind      string         `json:"source_kind"`
	ExportTimeBasis string         `json:"export_time_basis"`
	PrivacyMode     string         `json:"privacy_mode"`
	DatasetCounts   map[string]int `json:"dataset_counts"`
	Complete        bool           `json:"complete"`
	TotalBytes      int64          `json:"total_bytes"`
	Destination     string         `json:"destination"`
	Warnings        []string       `json:"warnings"`
}

type UnsupportedDataset struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type DatasetEntry struct {
	Name             string `json:"name"`
	Path             string `json:"path"`
	SchemaPath       string `json:"schema_path"`
	RecordCount      int    `json:"record_count"`
	OmittedRecords   int    `json:"omitted_record_count"`
	Complete         bool   `json:"complete"`
	PartialReason    string `json:"partial_reason,omitempty"`
	SourceEndpoint   string `json:"source_endpoint"`
	PagesFetched     int    `json:"pages_fetched"`
	FirstRecordTime  string `json:"first_record_time,omitempty"`
	LastRecordTime   string `json:"last_record_time,omitempty"`
	ProjectionNotice string `json:"projection_notice,omitempty"`
}

type LinkEntry struct {
	Name           string `json:"name"`
	Path           string `json:"path"`
	SchemaPath     string `json:"schema_path"`
	RecordCount    int    `json:"record_count"`
	OmittedRecords int    `json:"omitted_record_count"`
	Complete       bool   `json:"complete"`
	PartialReason  string `json:"partial_reason,omitempty"`
	SourceEndpoint string `json:"source_endpoint"`
}

type Manifest struct {
	BundleSchemaVersion       string               `json:"bundle_schema_version"`
	ExportID                  string               `json:"export_id"`
	CreatedAt                 string               `json:"created_at"`
	ExportStartedAt           string               `json:"export_started_at"`
	ExportCompletedAt         string               `json:"export_completed_at"`
	RequestedFrom             string               `json:"requested_from"`
	RequestedTo               string               `json:"requested_to"`
	EffectiveFrom             string               `json:"effective_from"`
	EffectiveTo               string               `json:"effective_to"`
	SourceKind                string               `json:"source_kind"`
	ExportTimeBasis           string               `json:"export_time_basis"`
	SourceServerVersion       string               `json:"source_server_version"`
	SourceRevision            string               `json:"source_revision,omitempty"`
	SourceAPIVersion          string               `json:"source_api_version"`
	PrivacyMode               string               `json:"privacy_mode"`
	PseudonymAlgorithm        string               `json:"pseudonym_algorithm"`
	TransactionallyConsistent bool                 `json:"transactionally_consistent"`
	CutoffEnforced            bool                 `json:"cutoff_enforced"`
	Complete                  bool                 `json:"complete"`
	PartialReasons            []string             `json:"partial_reasons"`
	Datasets                  []DatasetEntry       `json:"datasets"`
	Links                     []LinkEntry          `json:"links"`
	RecordCounts              map[string]int       `json:"record_counts"`
	OmittedRecordCounts       map[string]int       `json:"omitted_record_counts"`
	UnsupportedDatasets       []UnsupportedDataset `json:"unsupported_datasets"`
	Warnings                  []string             `json:"warnings"`
	TotalUncompressedBytes    int64                `json:"total_uncompressed_bytes"`
	FileChecksums             map[string]string    `json:"file_checksums"`
}

type recordBase struct {
	SchemaVersion  string `json:"schema_version"`
	ExportID       string `json:"export_id"`
	SourceRecordID string `json:"source_record_id"`
}

type ExportSnapshotRecord struct {
	recordBase
	ID                        string `json:"id"`
	CreatedAt                 string `json:"created_at"`
	SourceKind                string `json:"source_kind"`
	ExportTimeBasis           string `json:"export_time_basis"`
	RequestedFrom             string `json:"requested_from"`
	RequestedTo               string `json:"requested_to"`
	EffectiveFrom             string `json:"effective_from"`
	EffectiveTo               string `json:"effective_to"`
	Complete                  bool   `json:"complete"`
	TransactionallyConsistent bool   `json:"transactionally_consistent"`
	CutoffEnforced            bool   `json:"cutoff_enforced"`
	PrivacyMode               string `json:"privacy_mode"`
	SourceServerVersion       string `json:"source_server_version"`
	SourceAPIVersion          string `json:"source_api_version"`
	AssetCount                int    `json:"asset_count"`
	FlowCount                 int    `json:"flow_count"`
	AlertCount                int    `json:"alert_count"`
	InvestigationCount        int    `json:"investigation_count"`
	EvidenceCount             int    `json:"evidence_count"`
	ScanCount                 int    `json:"scan_count"`
	SensorCount               int    `json:"sensor_count"`
	DomainCount               int    `json:"domain_count"`
	WarningCount              int    `json:"warning_count"`
}

type SensorRecord struct {
	recordBase
	ID                     string `json:"id"`
	LabelToken             string `json:"label_token"`
	SensorVersion          string `json:"sensor_version,omitempty"`
	LastHeartbeat          string `json:"last_heartbeat,omitempty"`
	CaptureState           string `json:"capture_state"`
	CoverageState          string `json:"coverage_state"`
	PacketDrops            uint64 `json:"packet_drop_count"`
	DecodeFailures         uint64 `json:"decode_failure_count"`
	FlowTableEntries       int    `json:"flow_table_entries"`
	FlowTableCapacity      int    `json:"flow_table_capacity"`
	CapacityFlowFlushes    uint64 `json:"capacity_flow_flush_count"`
	QueueDepth             int    `json:"queue_depth"`
	QueueCapacity          int    `json:"queue_capacity"`
	SpoolBytes             int64  `json:"spool_bytes"`
	SpoolCapacityBytes     int64  `json:"spool_capacity_bytes"`
	SpoolRejectedEvents    uint64 `json:"spool_rejected_event_count"`
	UploadLagSeconds       int64  `json:"upload_lag_seconds"`
	HostInspectionEnabled  bool   `json:"host_inspection_enabled"`
	LastSuccessfulDelivery string `json:"last_successful_delivery,omitempty"`
}

type AssetRecord struct {
	recordBase
	ID                 string  `json:"id"`
	DisplayToken       string  `json:"display_token"`
	Role               string  `json:"role"`
	IdentityConfidence float64 `json:"identity_confidence"`
	FirstSeen          string  `json:"first_seen"`
	LastSeen           string  `json:"last_seen"`
	Merged             bool    `json:"merged"`
	ServiceCount       int     `json:"service_count"`
	AlertCount         int     `json:"alert_count"`
	InvestigationCount int     `json:"investigation_count"`
}

type FlowRecord struct {
	recordBase
	ID                          string  `json:"id"`
	SensorID                    string  `json:"sensor_id,omitempty"`
	InitiatorAssetID            string  `json:"initiator_asset_id,omitempty"`
	ResponderAssetID            string  `json:"responder_asset_id,omitempty"`
	StartedAt                   string  `json:"started_at"`
	EndedAt                     string  `json:"ended_at"`
	AddressFamily               string  `json:"address_family"`
	Protocol                    string  `json:"protocol"`
	Direction                   string  `json:"direction"`
	InitiatorScope              string  `json:"initiator_scope"`
	ResponderScope              string  `json:"responder_scope"`
	InitiatorPort               uint16  `json:"initiator_port"`
	ResponderPort               uint16  `json:"responder_port"`
	InitiatorPackets            uint64  `json:"initiator_packets"`
	ResponderPackets            uint64  `json:"responder_packets"`
	InitiatorBytes              uint64  `json:"initiator_bytes"`
	ResponderBytes              uint64  `json:"responder_bytes"`
	Partial                     bool    `json:"partial"`
	CaptureComplete             bool    `json:"capture_complete"`
	FlushReason                 string  `json:"flush_reason,omitempty"`
	OrientationConfidence       string  `json:"orientation_confidence"`
	CommunityIDToken            string  `json:"community_id_token,omitempty"`
	RemoteIPToken               string  `json:"remote_ip_token,omitempty"`
	DomainID                    string  `json:"domain_id,omitempty"`
	DomainAttributionSource     string  `json:"domain_attribution_source,omitempty"`
	DomainAttributionConfidence float64 `json:"domain_attribution_confidence,omitempty"`
	DomainAttributionStatus     string  `json:"domain_attribution_status"`
	DomainAttributionCandidates int     `json:"domain_attribution_candidates"`
	ASN                         uint64  `json:"asn,omitempty"`
	CountryCode                 string  `json:"country_code,omitempty"`
	CloudProvider               string  `json:"cloud_provider,omitempty"`
	ApplicationClassification   string  `json:"application_classification,omitempty"`
	ClassificationConfidence    float64 `json:"classification_confidence,omitempty"`
}

type AlertRecord struct {
	recordBase
	ID                   string  `json:"id"`
	RuleID               string  `json:"rule_id"`
	DetectorFamily       string  `json:"detector_family"`
	Severity             string  `json:"severity"`
	Confidence           float64 `json:"confidence"`
	Status               string  `json:"status"`
	FirstOccurrence      string  `json:"first_occurrence"`
	LastOccurrence       string  `json:"last_occurrence"`
	OccurrenceCount      int     `json:"occurrence_count"`
	AssetID              string  `json:"asset_id,omitempty"`
	StructuredReasonCode string  `json:"structured_reason_code"`
}

type InvestigationRecord struct {
	recordBase
	ID                  string  `json:"id"`
	Status              string  `json:"status"`
	PriorityScore       int     `json:"priority_score"`
	Confidence          float64 `json:"confidence"`
	OpenedAt            string  `json:"opened_at"`
	UpdatedAt           string  `json:"updated_at"`
	FirstOccurrence     string  `json:"first_occurrence"`
	LastOccurrence      string  `json:"last_occurrence"`
	OccurrenceCount     int     `json:"occurrence_count"`
	EvidenceCount       int     `json:"evidence_count"`
	PrimaryAssetID      string  `json:"primary_asset_id,omitempty"`
	CorrelationToken    string  `json:"correlation_token,omitempty"`
	SuppressionAdjusted bool    `json:"suppression_adjusted"`
	PrioritySemantics   string  `json:"priority_semantics"`
}

type InvestigationEvidenceRecord struct {
	recordBase
	ID                   string  `json:"id"`
	InvestigationID      string  `json:"investigation_id"`
	OccurredAt           string  `json:"occurred_at"`
	Kind                 string  `json:"kind"`
	SourceType           string  `json:"source_type"`
	Confidence           float64 `json:"confidence"`
	ResourceToken        string  `json:"resource_token,omitempty"`
	StructuredReasonCode string  `json:"structured_reason_code"`
}

type ScanRecord struct {
	recordBase
	ID                    string `json:"id"`
	SensorID              string `json:"sensor_id,omitempty"`
	Profile               string `json:"profile"`
	Status                string `json:"status"`
	StartedAt             string `json:"started_at"`
	CompletedAt           string `json:"completed_at,omitempty"`
	TargetCount           int    `json:"target_count"`
	DiscoveredAssetCount  int    `json:"discovered_asset_count"`
	Complete              bool   `json:"complete"`
	Cancelled             bool   `json:"cancelled"`
	Partial               bool   `json:"partial"`
	NegativeDiffPermitted bool   `json:"negative_diff_permitted"`
}

type DomainRecord struct {
	recordBase
	ID                     string  `json:"id"`
	DomainToken            string  `json:"domain_token"`
	RegistrableDomainToken string  `json:"registrable_domain_token,omitempty"`
	AttributionSource      string  `json:"attribution_source"`
	Confidence             float64 `json:"confidence"`
	ASN                    uint64  `json:"asn,omitempty"`
	CountryCode            string  `json:"country_code,omitempty"`
	CloudProvider          string  `json:"cloud_provider,omitempty"`
	FirstSeen              string  `json:"first_seen"`
	LastSeen               string  `json:"last_seen"`
}

type linkBase struct {
	recordBase
	ID             string `json:"id"`
	SourceObjectID string `json:"source_object_id"`
	TargetObjectID string `json:"target_object_id"`
}

type SensorObservedFlowLink struct {
	linkBase
	ObservedAt string `json:"observed_at"`
}

type AssetParticipatedInFlowLink struct {
	linkBase
	ParticipationRole     string `json:"participation_role"`
	OrientationConfidence string `json:"orientation_confidence"`
}

type AssetHasAlertLink struct {
	linkBase
	ObservedAt string `json:"observed_at"`
}

type InvestigationContainsEvidenceLink struct {
	linkBase
	OccurredAt string `json:"occurred_at"`
}

type FlowAttributedToDomainLink struct {
	linkBase
	AttributionSource     string  `json:"attribution_source"`
	AttributionConfidence float64 `json:"attribution_confidence"`
	TTLValid              bool    `json:"ttl_valid"`
	Ambiguous             bool    `json:"ambiguous"`
}
