package scheduler

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/discovery"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/scanner"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/telemetry"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

var ErrQueueFull = errors.New("scan queue is full")

type Request struct {
	CIDR      string
	Profile   string
	SensorID  string
	Initiator string
}

type job struct {
	scan    contracts.ScanRun
	targets []netip.Addr
	profile scanner.Profile
	ctx     context.Context
	cancel  context.CancelFunc
}

type Scheduler struct {
	ctx       context.Context
	cancel    context.CancelFunc
	store     storage.Store
	validator *discovery.ScopeValidator
	backend   scanner.Backend
	profiles  map[string]config.ScanProfile
	queue     chan job
	bus       *events.Bus
	metrics   *telemetry.Metrics
	mu        sync.Mutex
	running   map[string]context.CancelFunc
	done      chan struct{}
}

func New(parent context.Context, store storage.Store, validator *discovery.ScopeValidator, backend scanner.Backend, profiles map[string]config.ScanProfile, bus *events.Bus, metrics *telemetry.Metrics) *Scheduler {
	ctx, cancel := context.WithCancel(parent)
	scheduler := &Scheduler{ctx: ctx, cancel: cancel, store: store, validator: validator, backend: backend, profiles: profiles, queue: make(chan job, 8), bus: bus, metrics: metrics, running: map[string]context.CancelFunc{}, done: make(chan struct{})}
	go scheduler.worker()
	return scheduler
}

func (scheduler *Scheduler) Close() {
	scheduler.cancel()
	<-scheduler.done
}

func (scheduler *Scheduler) Schedule(ctx context.Context, request Request) (contracts.ScanRun, error) {
	profileConfig, ok := scheduler.profiles[request.Profile]
	if !ok {
		return contracts.ScanRun{}, fmt.Errorf("unknown scan profile %q", request.Profile)
	}
	targets, err := scheduler.validator.Targets(request.CIDR)
	if err != nil {
		return contracts.ScanRun{}, err
	}
	profile := scanner.Profile{Name: request.Profile, Timeout: profileConfig.Timeout.Value(), HostTimeout: min(profileConfig.Timeout.Value()/2, 5*time.Minute), BatchSize: profileConfig.BatchSize, ParallelBatches: profileConfig.MaxParallelBatches, ServiceDetection: profileConfig.ServiceDetection, Thorough: request.Profile == "thorough"}
	if err := profile.Validate(); err != nil {
		return contracts.ScanRun{}, err
	}
	targetStrings := make([]string, len(targets))
	for index, target := range targets {
		targetStrings[index] = target.String()
	}
	scannerVersion, versionErr := scheduler.backend.Version(ctx)
	scan := contracts.ScanRun{ID: ids.New(), SensorID: request.SensorID, Initiator: request.Initiator, Profile: request.Profile, AuthorizedScope: request.CIDR, ActualTargets: targetStrings, Exclusions: []string{}, ScannerVersion: scannerVersion, Status: "queued", StartedAt: time.Now().UTC(), TargetCount: len(targets), BatchCount: (len(targets) + profile.BatchSize - 1) / profile.BatchSize, Warnings: []string{}, Errors: []string{}, EffectiveOptions: map[string]any{"backend": scheduler.backend.Name(), "batch_size": profile.BatchSize, "parallel_batches": profile.ParallelBatches, "service_detection": profile.ServiceDetection, "timeout": profile.Timeout.String()}}
	if versionErr != nil {
		scan.Warnings = append(scan.Warnings, "scanner version unavailable: "+versionErr.Error())
	}
	if err := scheduler.store.CreateScan(ctx, scan); err != nil {
		return contracts.ScanRun{}, err
	}
	jobContext, cancel := context.WithCancel(scheduler.ctx)
	item := job{scan: scan, targets: targets, profile: profile, ctx: jobContext, cancel: cancel}
	select {
	case scheduler.queue <- item:
		scheduler.mu.Lock()
		scheduler.running[scan.ID] = cancel
		scheduler.mu.Unlock()
		scheduler.metrics.ScansScheduled.Add(1)
		scheduler.bus.Publish("scan.queued", scan)
		return scan, nil
	default:
		cancel()
		now := time.Now().UTC()
		scan.Status, scan.FinishedAt, scan.Errors = "failed", &now, []string{ErrQueueFull.Error()}
		_ = scheduler.store.UpdateScan(ctx, scan)
		return contracts.ScanRun{}, ErrQueueFull
	}
}

func (scheduler *Scheduler) Cancel(scanID string) error {
	scheduler.mu.Lock()
	cancel, ok := scheduler.running[scanID]
	scheduler.mu.Unlock()
	if !ok {
		return storage.ErrNotFound
	}
	cancel()
	return nil
}

func (scheduler *Scheduler) worker() {
	defer close(scheduler.done)
	for {
		select {
		case <-scheduler.ctx.Done():
			return
		case item := <-scheduler.queue:
			scheduler.run(item)
		}
	}
}

func (scheduler *Scheduler) run(item job) {
	defer func() {
		item.cancel()
		scheduler.mu.Lock()
		delete(scheduler.running, item.scan.ID)
		scheduler.mu.Unlock()
	}()
	item.scan.Status = "running"
	_ = scheduler.store.UpdateScan(scheduler.ctx, item.scan)
	scheduler.bus.Publish("scan.running", item.scan)
	results, err := scheduler.backend.Scan(item.ctx, item.targets, item.profile)
	if err != nil {
		item.scan.Errors = append(item.scan.Errors, err.Error())
	}
	for _, batch := range results {
		finishedAt := time.Now().UTC()
		batchStatus := "completed"
		if batch.Error != "" {
			batchStatus = "failed"
		}
		batchRecord := contracts.ScanBatch{ID: ids.New(), ScanID: item.scan.ID, Number: batch.Number, Targets: batch.Targets, Status: batchStatus, ExitStatus: batch.ExitStatus, Error: batch.Error, Warnings: batch.Warnings, Runtime: batch.Runtime, StartedAt: finishedAt.Add(-batch.Runtime), FinishedAt: finishedAt}
		if persistErr := scheduler.store.RecordScanBatch(scheduler.ctx, batchRecord); persistErr != nil {
			item.scan.Errors = append(item.scan.Errors, "persist scan batch: "+persistErr.Error())
		}
		item.scan.Warnings = append(item.scan.Warnings, batch.Warnings...)
		if batch.Error != "" {
			item.scan.Errors = append(item.scan.Errors, fmt.Sprintf("batch %d: %s", batch.Number, batch.Error))
			continue
		}
		for _, host := range batch.Hosts {
			if host.Status != "up" || len(host.Addresses) == 0 {
				continue
			}
			item.scan.Discovered++
			if err := scheduler.ingestHost(item, batchRecord.ID, host); err != nil {
				item.scan.Errors = append(item.scan.Errors, "ingest scan finding: "+err.Error())
			}
		}
	}
	now := time.Now().UTC()
	item.scan.FinishedAt = &now
	switch {
	case errors.Is(item.ctx.Err(), context.Canceled):
		item.scan.Status = "cancelled"
		item.scan.Errors = append(item.scan.Errors, "cancelled by operator or shutdown")
	case len(item.scan.Errors) > 0 && item.scan.Discovered == 0:
		item.scan.Status = "failed"
		scheduler.metrics.ScanFailures.Add(1)
	case len(item.scan.Errors) > 0:
		item.scan.Status = "partial"
		scheduler.metrics.ScanFailures.Add(1)
	default:
		item.scan.Status = "completed"
	}
	if err := scheduler.store.UpdateScan(scheduler.ctx, item.scan); err != nil {
		item.scan.Errors = append(item.scan.Errors, "persist final scan state: "+err.Error())
	}
	scheduler.bus.Publish("scan."+item.scan.Status, item.scan)
}

func (scheduler *Scheduler) ingestHost(item job, batchID string, host scanner.Host) error {
	hostname := ""
	if len(host.Hostnames) > 0 {
		hostname = host.Hostnames[0]
	}
	address := host.Addresses[0]
	evidence := []contracts.Evidence{{ID: ids.New(), Source: "nmap", Summary: fmt.Sprintf("Nmap %s profile reported host %s as up", item.profile.Name, address), Confidence: 0.9}}
	if len(host.Services) == 0 {
		event := contracts.Event{SchemaVersion: 1, EventID: ids.New(), IdempotencyKey: item.scan.ID + ":host:" + address, SensorID: item.scan.SensorID, Kind: contracts.EventNetworkObservation, ObservedAt: time.Now().UTC(), IPVersion: ipVersion(address), Source: contracts.Endpoint{IP: address, Hostname: hostname}, Observation: "nmap", Evidence: evidence}
		result, err := scheduler.store.Ingest(item.ctx, event)
		if err != nil {
			return err
		}
		if err := scheduler.store.RecordScanFinding(item.ctx, contracts.ScanFinding{ID: ids.New(), ScanID: item.scan.ID, BatchID: batchID, AssetID: result.AssetID, Type: "host", Address: address, Details: map[string]any{"hostname": hostname, "status": host.Status}, ObservedAt: event.ObservedAt}); err != nil {
			return err
		}
		scheduler.bus.Publish("observation.ingested", result)
		return nil
	}
	for _, service := range host.Services {
		event := contracts.Event{SchemaVersion: 1, EventID: ids.New(), IdempotencyKey: fmt.Sprintf("%s:service:%s:%s:%d", item.scan.ID, address, service.Protocol, service.Port), SensorID: item.scan.SensorID, Kind: contracts.EventServiceObservation, ObservedAt: time.Now().UTC(), IPVersion: ipVersion(address), Transport: service.Protocol, Source: contracts.Endpoint{IP: address, Hostname: hostname}, Observation: "nmap", Service: &service, Evidence: evidence}
		result, err := scheduler.store.Ingest(item.ctx, event)
		if err != nil {
			return err
		}
		if err := scheduler.store.RecordScanFinding(item.ctx, contracts.ScanFinding{ID: ids.New(), ScanID: item.scan.ID, BatchID: batchID, AssetID: result.AssetID, Type: "service", Address: address, Details: map[string]any{"hostname": hostname, "service": service}, ObservedAt: event.ObservedAt}); err != nil {
			return err
		}
		scheduler.bus.Publish("observation.ingested", result)
	}
	return nil
}

func ipVersion(address string) int {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return 0
	}
	if parsed.Is4() {
		return 4
	}
	return 6
}
