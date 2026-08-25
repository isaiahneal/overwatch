package storage

import (
	"context"
	"errors"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

var ErrNotFound = errors.New("not found")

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

type Store interface {
	Ingest(context.Context, contracts.Event) (IngestResult, error)
	Quarantine(context.Context, string, string, string, []byte) error
	Summary(context.Context) (contracts.Summary, error)
	ListAssets(context.Context, ListOptions) (contracts.Page[contracts.Asset], error)
	GetAsset(context.Context, string) (contracts.Asset, error)
	MergeAssets(context.Context, string, string, string, string) (contracts.IdentityAction, error)
	SplitAsset(context.Context, string, string, string) (contracts.IdentityAction, error)
	ListFlows(context.Context, ListOptions) (contracts.Page[contracts.Flow], error)
	ListAlerts(context.Context, ListOptions) (contracts.Page[contracts.Alert], error)
	UpdateAlert(context.Context, string, string, string, string) (contracts.Alert, error)
	ListScans(context.Context, ListOptions) (contracts.Page[contracts.ScanRun], error)
	ListSensors(context.Context) ([]contracts.Sensor, error)
	CreateScan(context.Context, contracts.ScanRun) error
	UpdateScan(context.Context, contracts.ScanRun) error
	RecordScanBatch(context.Context, contracts.ScanBatch) error
	RecordScanFinding(context.Context, contracts.ScanFinding) error
	Close()
}
