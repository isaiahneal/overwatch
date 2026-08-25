package storage

import (
	"context"
	"errors"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrInvalidInput = errors.New("invalid input")
	ErrConflict     = errors.New("conflict")
)

type IngestResult struct {
	Duplicate bool   `json:"duplicate"`
	AssetID   string `json:"asset_id,omitempty"`
	FlowID    string `json:"flow_id,omitempty"`
	AlertID   string `json:"alert_id,omitempty"`
}

type ListOptions struct {
	Limit  int
	Cursor string
	Query  string
	Status string
}

type TimelineOptions struct {
	Limit  int
	Cursor string
	From   *time.Time
	To     *time.Time
	Types  []string
}

type OperatorSession struct {
	ID            string
	TokenHash     string
	CSRFHash      string
	Actor         string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	LastUsedAt    time.Time
	RevokedAt     *time.Time
	UserAgentHash string
}

type Store interface {
	Ingest(context.Context, contracts.Event) (IngestResult, error)
	Quarantine(context.Context, string, string, string, []byte) error
	Summary(context.Context) (contracts.Summary, error)
	ListAssets(context.Context, ListOptions) (contracts.Page[contracts.Asset], error)
	GetAsset(context.Context, string) (contracts.Asset, error)
	UpdateAssetRole(context.Context, string, string, string, string) (contracts.Asset, error)
	AssetTimeline(context.Context, string, TimelineOptions) (contracts.Page[contracts.TimelineEntry], error)
	MergeAssets(context.Context, string, string, string, string) (contracts.IdentityAction, error)
	SplitAsset(context.Context, string, string, string) (contracts.IdentityAction, error)
	ListFlows(context.Context, ListOptions) (contracts.Page[contracts.Flow], error)
	GetFlow(context.Context, string) (contracts.Flow, error)
	ListAlerts(context.Context, ListOptions) (contracts.Page[contracts.Alert], error)
	GetAlert(context.Context, string) (contracts.Alert, error)
	UpdateAlert(context.Context, string, string, string, string) (contracts.Alert, error)
	ListScans(context.Context, ListOptions) (contracts.Page[contracts.ScanRun], error)
	GetScan(context.Context, string) (contracts.ScanRun, error)
	ScanDiff(context.Context, string) (contracts.ScanDiff, error)
	SensorExists(context.Context, string) (bool, error)
	ListSensors(context.Context) ([]contracts.Sensor, error)
	Search(context.Context, string, int) ([]contracts.SearchResult, error)
	ListInvestigations(context.Context, ListOptions) (contracts.Page[contracts.Investigation], error)
	GetInvestigation(context.Context, string) (contracts.Investigation, error)
	InvestigationEvidence(context.Context, string, ListOptions) (contracts.Page[contracts.InvestigationEvidence], error)
	UpdateInvestigation(context.Context, string, string, string, string) (contracts.Investigation, error)
	ListSuppressions(context.Context, ListOptions) (contracts.Page[contracts.Suppression], error)
	CreateSuppression(context.Context, contracts.Suppression) (contracts.Suppression, error)
	DeleteSuppression(context.Context, string, string) error
	ListDatasets(context.Context) ([]contracts.DatasetState, error)
	UpsertDataset(context.Context, contracts.DatasetState) error
	PrivacySummary(context.Context) (contracts.PrivacySummary, error)
	OperatorCredential(context.Context) (string, string, bool, error)
	SetOperatorCredential(context.Context, string, string) error
	CreateOperatorSession(context.Context, OperatorSession, int) error
	OperatorSession(context.Context, string) (OperatorSession, error)
	TouchOperatorSession(context.Context, string, time.Time) error
	RevokeOperatorSession(context.Context, string) error
	RevokeAllOperatorSessions(context.Context, string) (int64, error)
	OperatorAuthStatus(context.Context) (bool, int, error)
	RecordAudit(context.Context, string, string, string, string, map[string]any) error
	CreateScan(context.Context, contracts.ScanRun) error
	UpdateScan(context.Context, contracts.ScanRun) error
	RecordScanBatch(context.Context, contracts.ScanBatch) error
	RecordScanFinding(context.Context, contracts.ScanFinding) error
	Close()
}
