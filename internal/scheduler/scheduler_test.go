package scheduler

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/discovery"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/scanner"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/telemetry"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type fixtureBackend struct{}

func (fixtureBackend) Name() string                            { return "fixture" }
func (fixtureBackend) Version(context.Context) (string, error) { return "fixture-scanner 1.0", nil }
func (fixtureBackend) Scan(_ context.Context, targets []netip.Addr, _ scanner.Profile) ([]scanner.BatchResult, error) {
	return []scanner.BatchResult{{Number: 0, Targets: []string{targets[0].String()}, ExitStatus: 0, Runtime: 5 * time.Millisecond, Hosts: []scanner.Host{{Status: "up", Addresses: []string{targets[0].String()}, Hostnames: []string{"fixture.local"}, Services: []contracts.Service{{Port: 22, Protocol: "tcp", Name: "ssh"}}}}}}, nil
}

type fixtureStore struct {
	storage.Store
	mu       sync.Mutex
	batches  int
	findings int
	final    chan contracts.ScanRun
}

func (store *fixtureStore) CreateScan(context.Context, contracts.ScanRun) error { return nil }
func (store *fixtureStore) UpdateScan(_ context.Context, scan contracts.ScanRun) error {
	if scan.Status == "completed" || scan.Status == "partial" || scan.Status == "failed" || scan.Status == "cancelled" {
		store.final <- scan
	}
	return nil
}
func (store *fixtureStore) RecordScanBatch(context.Context, contracts.ScanBatch) error {
	store.mu.Lock()
	store.batches++
	store.mu.Unlock()
	return nil
}
func (store *fixtureStore) RecordScanFinding(context.Context, contracts.ScanFinding) error {
	store.mu.Lock()
	store.findings++
	store.mu.Unlock()
	return nil
}
func (store *fixtureStore) Ingest(context.Context, contracts.Event) (storage.IngestResult, error) {
	return storage.IngestResult{AssetID: "asset-fixture"}, nil
}

func TestScheduledDiscoveryPersistsBatchFindingAndFinalState(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	store := &fixtureStore{final: make(chan contracts.ScanRun, 1)}
	scheduler := New(t.Context(), store, validator, fixtureBackend{}, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1, ServiceDetection: true}}, events.NewBus(4), &telemetry.Metrics{})
	defer scheduler.Close()
	scan, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"})
	if err != nil || scan.ScannerVersion != "fixture-scanner 1.0" || scan.EffectiveOptions["backend"] != "fixture" || len(scan.ActualTargets) != 1 {
		t.Fatalf("scan=%+v err=%v", scan, err)
	}
	select {
	case final := <-store.final:
		store.mu.Lock()
		defer store.mu.Unlock()
		if final.Status != "completed" || final.Discovered != 1 || store.batches != 1 || store.findings != 1 {
			t.Fatalf("final=%+v batches=%d findings=%d", final, store.batches, store.findings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not complete")
	}
}
