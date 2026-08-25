package scheduler

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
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

type partialFixtureBackend struct{}

func (partialFixtureBackend) Name() string { return "fixture" }
func (partialFixtureBackend) Version(context.Context) (string, error) {
	return "fixture-scanner 1.0", nil
}

type emptyFixtureBackend struct{}

func (emptyFixtureBackend) Name() string { return "fixture" }
func (emptyFixtureBackend) Version(context.Context) (string, error) {
	return "fixture-scanner 1.0", nil
}
func (emptyFixtureBackend) Scan(context.Context, []netip.Addr, scanner.Profile) ([]scanner.BatchResult, error) {
	return []scanner.BatchResult{{Number: 0, Targets: []string{"192.168.50.10"}, ExitStatus: 0}}, nil
}
func (partialFixtureBackend) Scan(_ context.Context, targets []netip.Addr, _ scanner.Profile) ([]scanner.BatchResult, error) {
	return []scanner.BatchResult{
		{Number: 0, Targets: []string{targets[0].String()}, ExitStatus: 0, Runtime: 5 * time.Millisecond, Hosts: []scanner.Host{{Status: "up", Addresses: []string{targets[0].String()}}}},
		{Number: 1, Targets: []string{"192.168.50.11"}, ExitStatus: 1, Error: "fixture batch failed", Runtime: 5 * time.Millisecond},
	}, nil
}

type cancellableFixtureBackend struct {
	started chan struct{}
	once    sync.Once
}

func (backend *cancellableFixtureBackend) Name() string { return "fixture-cancellable" }
func (backend *cancellableFixtureBackend) Version(context.Context) (string, error) {
	return "fixture-cancellable 1.0", nil
}
func (backend *cancellableFixtureBackend) Scan(ctx context.Context, _ []netip.Addr, _ scanner.Profile) ([]scanner.BatchResult, error) {
	backend.once.Do(func() { close(backend.started) })
	<-ctx.Done()
	return nil, ctx.Err()
}

type retryFixtureStore struct {
	*fixtureStore
	mu               sync.Mutex
	failFinalUpdates int
	finalAttempts    int
	cancelledContext bool
}

type reconciliationFixtureStore struct {
	contextWasCancelled bool
	interruptedAt       time.Time
	count               int64
	err                 error
}

func (store *reconciliationFixtureStore) ReconcileInterruptedScans(ctx context.Context, interruptedAt time.Time) (int64, error) {
	store.contextWasCancelled = ctx.Err() != nil
	store.interruptedAt = interruptedAt
	return store.count, store.err
}

func (store *retryFixtureStore) UpdateScan(ctx context.Context, scan contracts.ScanRun) error {
	if scan.Status != "completed" && scan.Status != "partial" && scan.Status != "failed" && scan.Status != "cancelled" {
		return store.fixtureStore.UpdateScan(ctx, scan)
	}
	store.mu.Lock()
	store.finalAttempts++
	store.cancelledContext = store.cancelledContext || ctx.Err() != nil
	shouldFail := store.finalAttempts <= store.failFinalUpdates
	store.mu.Unlock()
	if shouldFail {
		return errors.New("temporary final-state write failure")
	}
	return store.fixtureStore.UpdateScan(ctx, scan)
}

type fixtureStore struct {
	storage.Store
	mu              sync.Mutex
	created         int
	batches         int
	findings        int
	final           chan contracts.ScanRun
	sensorExists    bool
	sensorExistsErr error
	createScanErr   error
}

type diffFixtureStore struct {
	*fixtureStore
	snapshots int
	diffs     int
	lastDiff  contracts.ScanDiff
	diffDone  chan struct{}
}

func (store *diffFixtureStore) PreviousScanSnapshot(context.Context, contracts.ScanRun) (string, []scanner.Host, map[string]bool, error) {
	store.snapshots++
	return "previous-scan", []scanner.Host{{Status: "up", Addresses: []string{"192.168.50.20"}}}, map[string]bool{}, nil
}

func (store *diffFixtureStore) RecordScanDiff(_ context.Context, diff contracts.ScanDiff) error {
	store.lastDiff = diff
	store.diffs++
	if store.diffDone != nil {
		close(store.diffDone)
	}
	return nil
}

func TestCompletedEmptyScanStillComputesMissingHostDiff(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	store := &diffFixtureStore{fixtureStore: &fixtureStore{final: make(chan contracts.ScanRun, 2)}, diffDone: make(chan struct{})}
	scheduler := New(t.Context(), store, validator, emptyFixtureBackend{}, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1}}, "sensor-fixture", events.NewBus(4), &telemetry.Metrics{})
	defer scheduler.Close()
	if _, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-store.diffDone:
		final := <-store.final
		if final.Status != "completed" || final.Discovered != 0 || store.snapshots != 1 || store.diffs != 1 || len(store.lastDiff.Items) != 1 || store.lastDiff.Items[0].Type != scanner.DifferenceMissingHost {
			t.Fatalf("final=%+v snapshots=%d diffs=%d diff=%+v", final, store.snapshots, store.diffs, store.lastDiff)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not complete")
	}
}

func (store *fixtureStore) SensorExists(context.Context, string) (bool, error) {
	return store.sensorExists, store.sensorExistsErr
}
func (store *fixtureStore) CreateScan(context.Context, contracts.ScanRun) error {
	if store.createScanErr != nil {
		return store.createScanErr
	}
	store.mu.Lock()
	store.created++
	store.mu.Unlock()
	return nil
}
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
	scheduler := New(t.Context(), store, validator, fixtureBackend{}, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1, ServiceDetection: true}}, "sensor-fixture", events.NewBus(4), &telemetry.Metrics{})
	defer scheduler.Close()
	scan, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"})
	if err != nil || scan.ScannerVersion != "fixture-scanner 1.0" || scan.ScannerBackend != "fixture" || scan.EffectiveOptions["backend"] != "fixture" || len(scan.ActualTargets) != 1 {
		t.Fatalf("scan=%+v err=%v", scan, err)
	}
	select {
	case final := <-store.final:
		store.mu.Lock()
		defer store.mu.Unlock()
		if final.Status != "completed" || final.Discovered != 1 || store.batches != 1 || store.findings != 2 {
			t.Fatalf("final=%+v batches=%d findings=%d", final, store.batches, store.findings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not complete")
	}
}

func TestPartialScanSkipsUnsafeDifferentialComparison(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	store := &diffFixtureStore{fixtureStore: &fixtureStore{final: make(chan contracts.ScanRun, 4)}}
	scheduler := New(t.Context(), store, validator, partialFixtureBackend{}, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1}}, "sensor-fixture", events.NewBus(4), &telemetry.Metrics{})
	defer scheduler.Close()
	if _, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"}); err != nil {
		t.Fatal(err)
	}
	select {
	case final := <-store.final:
		if final.Status != "partial" || final.Discovered != 1 {
			t.Fatalf("final=%+v", final)
		}
		if store.snapshots != 0 || store.diffs != 0 {
			t.Fatalf("partial scan used differential store: snapshots=%d diffs=%d", store.snapshots, store.diffs)
		}
		if !strings.Contains(strings.Join(final.Warnings, " "), "Differential comparison skipped") {
			t.Fatalf("missing partial-diff warning: %v", final.Warnings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not complete")
	}
}

func TestFinalScanPersistenceRetriesBeforePublishingCompletion(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	store := &retryFixtureStore{fixtureStore: &fixtureStore{final: make(chan contracts.ScanRun, 1)}, failFinalUpdates: 2}
	scheduler := New(t.Context(), store, validator, emptyFixtureBackend{}, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1}}, "sensor-fixture", events.NewBus(4), &telemetry.Metrics{})
	defer scheduler.Close()
	if _, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"}); err != nil {
		t.Fatal(err)
	}
	select {
	case final := <-store.final:
		store.mu.Lock()
		defer store.mu.Unlock()
		if final.Status != "completed" || store.finalAttempts != 3 || store.cancelledContext {
			t.Fatalf("final=%+v attempts=%d cancelled_context=%t", final, store.finalAttempts, store.cancelledContext)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not persist the final state")
	}
}

func TestClosePersistsRunningAndQueuedScansAsCancelled(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	store := &retryFixtureStore{fixtureStore: &fixtureStore{final: make(chan contracts.ScanRun, 2)}}
	backend := &cancellableFixtureBackend{started: make(chan struct{})}
	scheduler := New(t.Context(), store, validator, backend, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1}}, "sensor-fixture", events.NewBus(4), &telemetry.Metrics{})
	first, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"})
	if err != nil {
		t.Fatal(err)
	}
	<-backend.started
	second, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.11/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"})
	if err != nil {
		t.Fatal(err)
	}
	scheduler.Close()
	statuses := map[string]string{}
	for range 2 {
		select {
		case final := <-store.final:
			statuses[final.ID] = final.Status
		case <-time.After(2 * time.Second):
			t.Fatal("scheduler abandoned a scan during shutdown")
		}
	}
	store.mu.Lock()
	cancelledContext := store.cancelledContext
	store.mu.Unlock()
	if statuses[first.ID] != "cancelled" || statuses[second.ID] != "cancelled" || cancelledContext {
		t.Fatalf("statuses=%v cancelled_context=%t", statuses, cancelledContext)
	}
}

func TestQueueFullDoesNotPersistUnadmittedScan(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	store := &fixtureStore{final: make(chan contracts.ScanRun, 16)}
	backend := &cancellableFixtureBackend{started: make(chan struct{})}
	scheduler := New(t.Context(), store, validator, backend, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1}}, "sensor-fixture", events.NewBus(32), &telemetry.Metrics{})
	defer scheduler.Close()
	if _, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.1/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"}); err != nil {
		t.Fatal(err)
	}
	<-backend.started
	for index := 0; index < cap(scheduler.queue); index++ {
		cidr := fmt.Sprintf("192.168.50.%d/32", index+2)
		if _, err := scheduler.Schedule(t.Context(), Request{CIDR: cidr, Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"}); err != nil {
			t.Fatalf("fill queue %d: %v", index, err)
		}
	}
	store.mu.Lock()
	createdBefore := store.created
	store.mu.Unlock()
	_, err = scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.250/32", Profile: "routine", SensorID: "sensor-fixture", Initiator: "test"})
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("queue-full error = %v", err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.created != createdBefore || createdBefore != cap(scheduler.queue)+1 {
		t.Fatalf("created scans after rejection=%d before=%d want=%d", store.created, createdBefore, cap(scheduler.queue)+1)
	}
}

func TestScheduleRejectsUnenrolledSensorBeforePersistence(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	store := &fixtureStore{final: make(chan contracts.ScanRun, 1)}
	scheduler := New(t.Context(), store, validator, fixtureBackend{}, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1}}, "sensor-fixture", events.NewBus(4), &telemetry.Metrics{})
	defer scheduler.Close()
	_, err = scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "unsafe sensor", Initiator: "test"})
	var requestError *RequestError
	if err == nil || !errors.As(err, &requestError) || !strings.Contains(err.Error(), "must match") {
		t.Fatalf("unsafe sensor error = %v", err)
	}
	_, err = scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: "attacker-created", Initiator: "test"})
	requestError = nil
	if err == nil || !errors.As(err, &requestError) || !strings.Contains(err.Error(), "configured or an enrolled sensor") {
		t.Fatalf("unenrolled sensor error = %v", err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.created != 0 {
		t.Fatalf("unenrolled sensor created %d durable scans", store.created)
	}
}

func TestScheduleDoesNotClassifyStorageFailuresAsRequestErrors(t *testing.T) {
	validator, err := discovery.NewScopeValidator([]string{"192.168.50.0/24"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		sensorID  string
		configure func(*fixtureStore)
		contains  string
	}{
		{
			name:     "sensor lookup",
			sensorID: "enrolled-sensor",
			configure: func(store *fixtureStore) {
				store.sensorExistsErr = errors.New("database lookup detail")
			},
			contains: "inspect scan sensor identity",
		},
		{
			name:     "scan persistence",
			sensorID: "sensor-fixture",
			configure: func(store *fixtureStore) {
				store.createScanErr = errors.New("database insert detail")
			},
			contains: "persist queued scan",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &fixtureStore{final: make(chan contracts.ScanRun, 1)}
			test.configure(store)
			scheduler := New(t.Context(), store, validator, fixtureBackend{}, map[string]config.ScanProfile{"routine": {Timeout: config.Duration(time.Minute), BatchSize: 8, MaxParallelBatches: 1}}, "sensor-fixture", events.NewBus(4), &telemetry.Metrics{})
			defer scheduler.Close()
			_, err := scheduler.Schedule(t.Context(), Request{CIDR: "192.168.50.10/32", Profile: "routine", SensorID: test.sensorID, Initiator: "test"})
			var requestError *RequestError
			if err == nil || errors.As(err, &requestError) || !strings.Contains(err.Error(), test.contains) {
				t.Fatalf("storage failure = %v request_error=%t", err, requestError != nil)
			}
			store.mu.Lock()
			defer store.mu.Unlock()
			if store.created != 0 {
				t.Fatalf("storage failure created %d durable scans", store.created)
			}
		})
	}
}

func TestReconcileInterruptedScansUsesBoundedNonCancelledContext(t *testing.T) {
	interruptedAt := time.Date(2026, 8, 25, 18, 0, 0, 0, time.UTC)
	store := &reconciliationFixtureStore{count: 2}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	count, err := ReconcileInterruptedScans(cancelled, store, interruptedAt)
	if err != nil || count != 2 || store.contextWasCancelled || !store.interruptedAt.Equal(interruptedAt) {
		t.Fatalf("count=%d err=%v cancelled=%t at=%s", count, err, store.contextWasCancelled, store.interruptedAt)
	}
}
