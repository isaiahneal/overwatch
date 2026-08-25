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

var (
	ErrQueueFull       = errors.New("scan queue is full")
	ErrSchedulerClosed = errors.New("scan scheduler is closed")
)

// RequestError marks a scan request that is safe to report to the caller as a
// client rejection. Operational failures deliberately use ordinary wrapped
// errors so the API boundary can sanitize them instead of exposing internals.
type RequestError struct {
	Message string
}

func (err *RequestError) Error() string { return err.Message }

func requestErrorf(format string, arguments ...any) error {
	return &RequestError{Message: fmt.Sprintf(format, arguments...)}
}

type Request struct {
	CIDR      string
	Profile   string
	SensorID  string
	Initiator string
}

type job struct {
	scan     contracts.ScanRun
	targets  []netip.Addr
	profile  scanner.Profile
	backend  scanner.Backend
	fallback scanner.Backend
	ctx      context.Context
	cancel   context.CancelFunc
	ready    <-chan struct{}
}

type scanDiffStore interface {
	PreviousScanSnapshot(context.Context, contracts.ScanRun) (string, []scanner.Host, map[string]bool, error)
	RecordScanDiff(context.Context, contracts.ScanDiff) error
}

type interruptedScanStore interface {
	ReconcileInterruptedScans(context.Context, time.Time) (int64, error)
}

// ReconcileInterruptedScans closes durable queued/running records left behind
// by a prior process. It intentionally uses a bounded context detached from a
// canceled startup caller so reconciliation is not skipped during restart.
func ReconcileInterruptedScans(ctx context.Context, store interruptedScanStore, interruptedAt time.Time) (int64, error) {
	persistContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	count, err := store.ReconcileInterruptedScans(persistContext, interruptedAt.UTC())
	if err != nil {
		return 0, fmt.Errorf("reconcile interrupted scans: %w", err)
	}
	return count, nil
}

type Scheduler struct {
	ctx                context.Context
	cancel             context.CancelFunc
	store              storage.Store
	validator          *discovery.ScopeValidator
	backend            scanner.Backend
	profiles           map[string]config.ScanProfile
	queue              chan job
	queueSlots         chan struct{}
	configuredSensorID string
	bus                *events.Bus
	metrics            *telemetry.Metrics
	mu                 sync.Mutex
	running            map[string]context.CancelFunc
	done               chan struct{}
}

func New(parent context.Context, store storage.Store, validator *discovery.ScopeValidator, backend scanner.Backend, profiles map[string]config.ScanProfile, configuredSensorID string, bus *events.Bus, metrics *telemetry.Metrics) *Scheduler {
	ctx, cancel := context.WithCancel(parent)
	queue := make(chan job, 8)
	scheduler := &Scheduler{ctx: ctx, cancel: cancel, store: store, validator: validator, backend: backend, profiles: profiles, queue: queue, queueSlots: make(chan struct{}, cap(queue)), configuredSensorID: configuredSensorID, bus: bus, metrics: metrics, running: map[string]context.CancelFunc{}, done: make(chan struct{})}
	go scheduler.worker()
	return scheduler
}

func (scheduler *Scheduler) Close() {
	scheduler.cancel()
	<-scheduler.done
}

func (scheduler *Scheduler) Schedule(ctx context.Context, request Request) (contracts.ScanRun, error) {
	if scheduler.ctx.Err() != nil {
		return contracts.ScanRun{}, ErrSchedulerClosed
	}
	if request.Profile == "" || len(request.Profile) > config.MaxScanProfileNameBytes {
		return contracts.ScanRun{}, requestErrorf("scan profile must be between 1 and %d bytes", config.MaxScanProfileNameBytes)
	}
	if !config.ValidSensorID(request.SensorID) {
		return contracts.ScanRun{}, requestErrorf("sensor ID must match %s and be at most %d bytes", "[A-Za-z0-9][A-Za-z0-9._:-]*", config.MaxSensorIDBytes)
	}
	if request.SensorID != scheduler.configuredSensorID {
		exists, err := scheduler.store.SensorExists(ctx, request.SensorID)
		if err != nil {
			return contracts.ScanRun{}, fmt.Errorf("inspect scan sensor identity: %w", err)
		}
		if !exists {
			return contracts.ScanRun{}, requestErrorf("sensor ID must identify the configured or an enrolled sensor")
		}
	}
	profileConfig, ok := scheduler.profiles[request.Profile]
	if !ok {
		return contracts.ScanRun{}, requestErrorf("unknown scan profile %q", request.Profile)
	}
	targets, err := scheduler.validator.Targets(request.CIDR)
	if err != nil {
		return contracts.ScanRun{}, requestErrorf("%s", err)
	}
	profile := scanner.Profile{Name: request.Profile, Timeout: profileConfig.Timeout.Value(), HostTimeout: min(profileConfig.Timeout.Value()/2, 5*time.Minute), BatchSize: profileConfig.BatchSize, ParallelBatches: profileConfig.MaxParallelBatches, ServiceDetection: profileConfig.ServiceDetection, Thorough: request.Profile == "thorough"}
	if err := profile.Validate(); err != nil {
		return contracts.ScanRun{}, err
	}
	targetStrings := make([]string, len(targets))
	for index, target := range targets {
		targetStrings[index] = target.String()
	}
	if err := scheduler.reserveQueueSlot(); err != nil {
		return contracts.ScanRun{}, err
	}
	queueSlotOwned := true
	defer func() {
		if queueSlotOwned {
			scheduler.releaseQueueSlot()
		}
	}()
	backend, fallback, scannerVersion, versionErr := scheduler.selectBackend(ctx, targets, profile)
	if backend == nil {
		return contracts.ScanRun{}, errors.New("no scanner backend is available")
	}
	scan := contracts.ScanRun{ID: ids.New(), SensorID: request.SensorID, Initiator: request.Initiator, Profile: request.Profile, AuthorizedScope: request.CIDR, ActualTargets: targetStrings, Exclusions: []string{}, ScannerVersion: scannerVersion, ScannerBackend: backend.Name(), Status: "queued", StartedAt: time.Now().UTC(), TargetCount: len(targets), BatchCount: (len(targets) + profile.BatchSize - 1) / profile.BatchSize, Warnings: []string{}, Errors: []string{}, EffectiveOptions: map[string]any{"backend": backend.Name(), "batch_size": profile.BatchSize, "parallel_batches": profile.ParallelBatches, "service_detection": profile.ServiceDetection, "timeout": profile.Timeout.String()}}
	if versionErr != nil {
		scan.Warnings = append(scan.Warnings, "scanner version unavailable: "+versionErr.Error())
	}
	if err := scheduler.store.CreateScan(ctx, scan); err != nil {
		return contracts.ScanRun{}, fmt.Errorf("persist queued scan: %w", err)
	}
	jobContext, cancel := context.WithCancel(scheduler.ctx)
	ready := make(chan struct{})
	item := job{scan: scan, targets: targets, profile: profile, backend: backend, fallback: fallback, ctx: jobContext, cancel: cancel, ready: ready}
	if scheduler.ctx.Err() != nil {
		cancel()
		now := time.Now().UTC()
		scan.Status, scan.FinishedAt, scan.Errors = "cancelled", &now, []string{ErrSchedulerClosed.Error()}
		return contracts.ScanRun{}, errors.Join(ErrSchedulerClosed, scheduler.persistFinalScan(ctx, scan))
	}
	scheduler.mu.Lock()
	scheduler.running[scan.ID] = cancel
	scheduler.mu.Unlock()
	removeRegistration := func() {
		scheduler.mu.Lock()
		delete(scheduler.running, scan.ID)
		scheduler.mu.Unlock()
	}
	select {
	case <-scheduler.ctx.Done():
		removeRegistration()
		cancel()
		now := time.Now().UTC()
		scan.Status, scan.FinishedAt, scan.Errors = "cancelled", &now, []string{ErrSchedulerClosed.Error()}
		return contracts.ScanRun{}, errors.Join(ErrSchedulerClosed, scheduler.persistFinalScan(ctx, scan))
	case scheduler.queue <- item:
		queueSlotOwned = false
		scheduler.metrics.ScansScheduled.Add(1)
		scheduler.bus.Publish("scan.queued", scan)
		close(ready)
		return scan, nil
	}
}

func (scheduler *Scheduler) reserveQueueSlot() error {
	if scheduler.ctx.Err() != nil {
		return ErrSchedulerClosed
	}
	select {
	case scheduler.queueSlots <- struct{}{}:
		if scheduler.ctx.Err() != nil {
			scheduler.releaseQueueSlot()
			return ErrSchedulerClosed
		}
		return nil
	default:
		return ErrQueueFull
	}
}

func (scheduler *Scheduler) releaseQueueSlot() {
	<-scheduler.queueSlots
}

func (scheduler *Scheduler) selectBackend(ctx context.Context, targets []netip.Addr, profile scanner.Profile) (scanner.Backend, scanner.Backend, string, error) {
	if selector, ok := scheduler.backend.(scanner.Selector); ok {
		selected, version := selector.Select(ctx, targets, profile)
		if selected == nil {
			return nil, nil, "", errors.New("scanner selector has no Nmap fallback")
		}
		var fallback scanner.Backend
		if selected.Name() == "arp-scan" {
			fallback = selector.Nmap
		}
		return selected, fallback, version, nil
	}
	if selector, ok := scheduler.backend.(*scanner.Selector); ok {
		selected, version := selector.Select(ctx, targets, profile)
		if selected == nil {
			return nil, nil, "", errors.New("scanner selector has no Nmap fallback")
		}
		var fallback scanner.Backend
		if selected.Name() == "arp-scan" {
			fallback = selector.Nmap
		}
		return selected, fallback, version, nil
	}
	version, err := scheduler.backend.Version(ctx)
	return scheduler.backend, nil, version, err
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
			scheduler.cancelQueuedJobs()
			return
		case item := <-scheduler.queue:
			scheduler.releaseQueueSlot()
			if scheduler.ctx.Err() != nil {
				scheduler.finalizeQueuedCancellation(item)
				continue
			}
			scheduler.run(item)
		}
	}
}

func (scheduler *Scheduler) cancelQueuedJobs() {
	for {
		select {
		case item := <-scheduler.queue:
			scheduler.releaseQueueSlot()
			scheduler.finalizeQueuedCancellation(item)
		default:
			return
		}
	}
}

func (scheduler *Scheduler) finalizeQueuedCancellation(item job) {
	<-item.ready
	defer func() {
		item.cancel()
		scheduler.mu.Lock()
		delete(scheduler.running, item.scan.ID)
		scheduler.mu.Unlock()
	}()
	now := time.Now().UTC()
	item.scan.Status = "cancelled"
	item.scan.FinishedAt = &now
	item.scan.Errors = append(item.scan.Errors, "cancelled before execution during scheduler shutdown")
	if err := scheduler.persistFinalScan(item.ctx, item.scan); err != nil {
		scheduler.publishPersistenceFailure(item.scan, err)
		return
	}
	scheduler.bus.Publish("scan.cancelled", item.scan)
}

func (scheduler *Scheduler) run(item job) {
	<-item.ready
	defer func() {
		item.cancel()
		scheduler.mu.Lock()
		delete(scheduler.running, item.scan.ID)
		scheduler.mu.Unlock()
	}()
	item.scan.Status = "running"
	if err := scheduler.store.UpdateScan(item.ctx, item.scan); err != nil {
		item.scan.Errors = append(item.scan.Errors, "persist running scan state: "+err.Error())
	}
	scheduler.bus.Publish("scan.running", item.scan)
	results, err := item.backend.Scan(item.ctx, item.targets, item.profile)
	if err != nil && item.fallback != nil && (errors.Is(err, scanner.ErrARPScanUnavailable) || errors.Is(err, scanner.ErrARPScanInappropriate)) {
		item.scan.Warnings = append(item.scan.Warnings, "arp-scan became unavailable after preflight; fell back to Nmap: "+err.Error())
		item.backend = item.fallback
		item.scan.ScannerBackend = item.backend.Name()
		item.scan.ScannerVersion, _ = item.backend.Version(item.ctx)
		item.scan.EffectiveOptions["backend"] = item.backend.Name()
		results, err = item.backend.Scan(item.ctx, item.targets, item.profile)
	}
	if err != nil {
		item.scan.Errors = append(item.scan.Errors, err.Error())
	}
	currentHosts := make([]scanner.Host, 0, item.scan.Discovered)
	for _, batch := range results {
		finishedAt := time.Now().UTC()
		batchStatus := "completed"
		if batch.Error != "" {
			batchStatus = "failed"
		}
		batchRecord := contracts.ScanBatch{ID: ids.New(), ScanID: item.scan.ID, Number: batch.Number, Targets: batch.Targets, Status: batchStatus, ExitStatus: batch.ExitStatus, Error: batch.Error, Warnings: batch.Warnings, Runtime: batch.Runtime, StartedAt: finishedAt.Add(-batch.Runtime), FinishedAt: finishedAt}
		if persistErr := scheduler.store.RecordScanBatch(item.ctx, batchRecord); persistErr != nil {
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
			currentHosts = append(currentHosts, host)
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
	if item.scan.Status == "partial" {
		item.scan.Warnings = append(item.scan.Warnings, "Differential comparison skipped because the scan was partial; missing or closed findings would be unsafe.")
	}
	if item.scan.Status == "completed" {
		if diffStore, ok := scheduler.store.(scanDiffStore); ok {
			previousID, previousHosts, previouslySeen, snapshotErr := diffStore.PreviousScanSnapshot(item.ctx, item.scan)
			if snapshotErr != nil {
				item.scan.Warnings = append(item.scan.Warnings, "calculate scan diff: "+snapshotErr.Error())
			} else if previousID != "" {
				diff, diffErr := scanner.CalculateScanDiff(previousHosts, currentHosts, scanner.ScanDiffOptions{ScanID: item.scan.ID, PreviousScanID: previousID, PreviouslySeen: previouslySeen, ObservedAt: now, MaximumItems: 32768})
				if diffErr != nil {
					item.scan.Warnings = append(item.scan.Warnings, "calculate scan diff: "+diffErr.Error())
				} else if diffErr = diffStore.RecordScanDiff(item.ctx, diff); diffErr != nil {
					item.scan.Warnings = append(item.scan.Warnings, "persist scan diff: "+diffErr.Error())
				}
			}
		}
	}
	if err := scheduler.persistFinalScan(item.ctx, item.scan); err != nil {
		scheduler.publishPersistenceFailure(item.scan, err)
		return
	}
	scheduler.bus.Publish("scan."+item.scan.Status, item.scan)
}

func (scheduler *Scheduler) persistFinalScan(parent context.Context, scan contracts.ScanRun) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	delays := [...]time.Duration{0, 10 * time.Millisecond, 25 * time.Millisecond}
	var combined error
	for attempt, delay := range delays {
		if attempt > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return errors.Join(combined, ctx.Err())
			case <-timer.C:
			}
		}
		if err := scheduler.store.UpdateScan(ctx, scan); err != nil {
			combined = errors.Join(combined, fmt.Errorf("attempt %d: %w", attempt+1, err))
			continue
		}
		return nil
	}
	return fmt.Errorf("persist final scan state after %d bounded attempts: %w", len(delays), combined)
}

func (scheduler *Scheduler) publishPersistenceFailure(scan contracts.ScanRun, err error) {
	scan.Errors = append(scan.Errors, err.Error())
	scheduler.metrics.ScanFailures.Add(1)
	scheduler.bus.Publish("scan.persistence_failed", scan)
}

func (scheduler *Scheduler) ingestHost(item job, batchID string, host scanner.Host) error {
	hostname := ""
	if len(host.Hostnames) > 0 {
		hostname = host.Hostnames[0]
	}
	address := host.Addresses[0]
	evidenceSource := item.scan.ScannerBackend
	if evidenceSource == "" {
		evidenceSource = item.backend.Name()
	}
	evidence := []contracts.Evidence{{ID: ids.New(), Source: evidenceSource, Summary: fmt.Sprintf("%s %s profile reported host %s as up", evidenceSource, item.profile.Name, address), Confidence: 0.9}}
	hostEvent := contracts.Event{SchemaVersion: 1, EventID: ids.New(), IdempotencyKey: item.scan.ID + ":host:" + address, SensorID: item.scan.SensorID, Kind: contracts.EventNetworkObservation, ObservedAt: time.Now().UTC(), IPVersion: ipVersion(address), Source: contracts.Endpoint{IP: address, Hostname: hostname}, Observation: evidenceSource, Evidence: evidence, Metadata: map[string]any{"mac_addresses": host.MACAddresses, "vendor": host.Vendor, "os": host.OS}}
	hostResult, err := scheduler.store.Ingest(item.ctx, hostEvent)
	if err != nil {
		return err
	}
	if err := scheduler.store.RecordScanFinding(item.ctx, contracts.ScanFinding{ID: ids.New(), ScanID: item.scan.ID, BatchID: batchID, AssetID: hostResult.AssetID, Type: "host", Address: address, Details: map[string]any{"hostname": hostname, "hostnames": host.Hostnames, "mac_addresses": host.MACAddresses, "vendor": host.Vendor, "os": host.OS, "status": host.Status}, ObservedAt: hostEvent.ObservedAt}); err != nil {
		return err
	}
	scheduler.bus.Publish("observation.ingested", hostResult)
	for _, service := range host.Services {
		event := contracts.Event{SchemaVersion: 1, EventID: ids.New(), IdempotencyKey: fmt.Sprintf("%s:service:%s:%s:%d", item.scan.ID, address, service.Protocol, service.Port), SensorID: item.scan.SensorID, Kind: contracts.EventServiceObservation, ObservedAt: time.Now().UTC(), IPVersion: ipVersion(address), Transport: service.Protocol, Source: contracts.Endpoint{IP: address, Hostname: hostname}, Observation: evidenceSource, Service: &service, Evidence: evidence}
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
