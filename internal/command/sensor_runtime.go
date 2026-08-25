package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/isaiahneal/overwatch/internal/capture"
	"github.com/isaiahneal/overwatch/internal/flows"
	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const sensorHealthInterval = 30 * time.Second

type sensorRuntimeMetrics struct {
	mu                     sync.Mutex
	startedAt              time.Time
	packets                uint64
	packetDrops            uint64
	decodeFailures         uint64
	eventQueueEntries      int
	eventQueueCapacity     int
	lastSuccessfulDelivery *time.Time
	captureIngestionLagMS  int64
	clockDriftMS           int64
}

func newSensorRuntimeMetrics(startedAt time.Time, eventQueueCapacity int) *sensorRuntimeMetrics {
	return &sensorRuntimeMetrics{startedAt: startedAt.UTC(), eventQueueCapacity: max(0, eventQueueCapacity)}
}

func (metrics *sensorRuntimeMetrics) Observe(event contracts.Event) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	if event.Kind == contracts.EventNetworkObservation || event.Kind == contracts.EventServiceObservation {
		metrics.packets = saturatingAdd(metrics.packets, event.Packets)
	}
	if event.Health != nil {
		metrics.packetDrops = max(metrics.packetDrops, event.Health.PacketDrops)
		metrics.decodeFailures = max(metrics.decodeFailures, event.Health.DecodeFailures)
	}
}

func (metrics *sensorRuntimeMetrics) ApplyPCAPStats(stats capture.ReplayStats) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.packets = stats.Packets
	metrics.decodeFailures = max(metrics.decodeFailures, stats.ParseErrors)
}

func (metrics *sensorRuntimeMetrics) AddDecodeFailures(count uint64) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.decodeFailures = saturatingAdd(metrics.decodeFailures, count)
}

func (metrics *sensorRuntimeMetrics) SetEventQueueEntries(entries int) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.eventQueueEntries = max(0, min(entries, metrics.eventQueueCapacity))
}

func (metrics *sensorRuntimeMetrics) ApplyLiveStats(stats capture.LiveStats) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.packets = max(metrics.packets, stats.PacketsReceived)
	metrics.packetDrops = max(metrics.packetDrops, saturatingAdd(stats.PacketsDropped, stats.InterfaceDropped))
}

func (metrics *sensorRuntimeMetrics) MarkDelivered(event contracts.Event, deliveredAt time.Time) {
	deliveredAt = deliveredAt.UTC()
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	copy := deliveredAt
	metrics.lastSuccessfulDelivery = &copy
	if event.Kind == contracts.EventSensorHealth || event.ObservedAt.IsZero() {
		return
	}
	if event.ObservedAt.After(deliveredAt) {
		metrics.clockDriftMS = max(metrics.clockDriftMS, event.ObservedAt.Sub(deliveredAt).Milliseconds())
		return
	}
	metrics.captureIngestionLagMS = deliveredAt.Sub(event.ObservedAt).Milliseconds()
}

func (metrics *sensorRuntimeMetrics) Health(now time.Time, state string, coverage contracts.CoverageMode, capabilities []contracts.SensorCapability, flowStats flows.Stats, spoolStats spool.Stats) contracts.SensorHealth {
	now = now.UTC()
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	elapsed := now.Sub(metrics.startedAt).Seconds()
	packetRate := float64(0)
	if elapsed > 0 {
		packetRate = float64(metrics.packets) / elapsed
	}
	queueEntries := metrics.eventQueueEntries
	if metrics.eventQueueCapacity > 0 {
		queueEntries = min(queueEntries, metrics.eventQueueCapacity)
	}
	lastSuccessfulDelivery := metrics.lastSuccessfulDelivery
	if lastSuccessfulDelivery != nil {
		copy := *lastSuccessfulDelivery
		lastSuccessfulDelivery = &copy
	}
	spoolRejected := uint64(0)
	if spoolStats.Overflows > 0 {
		spoolRejected = uint64(spoolStats.Overflows)
	}
	return contracts.SensorHealth{
		CaptureState:            state,
		CoverageMode:            coverage,
		Capabilities:            append([]contracts.SensorCapability(nil), capabilities...),
		PacketRate:              packetRate,
		PacketDrops:             metrics.packetDrops,
		DecodeFailures:          metrics.decodeFailures,
		FlowTableEntries:        flowStats.Current,
		FlowTableCapacity:       flowStats.Capacity,
		CapacityFlowFlushes:     flowStats.CapacityFlushes,
		EventQueueEntries:       queueEntries,
		EventQueueCapacity:      metrics.eventQueueCapacity,
		SpoolBytes:              spoolStats.Bytes,
		SpoolCapacityBytes:      spoolStats.MaxBytes,
		SpoolRejectedEvents:     spoolRejected,
		LastSuccessfulDelivery:  lastSuccessfulDelivery,
		CaptureToIngestionLagMS: max(int64(0), metrics.captureIngestionLagMS),
		ClockDriftMS:            metrics.clockDriftMS,
	}
}

func sensorHealthEvent(sensorID string, observedAt time.Time, health contracts.SensorHealth) contracts.Event {
	observedAt = observedAt.UTC()
	identity := fmt.Sprintf("%s|%s|%s|%d|%d|%d|%d", sensorID, observedAt.Format(time.RFC3339Nano), health.CaptureState, health.FlowTableEntries, health.CapacityFlowFlushes, health.SpoolBytes, health.DecodeFailures)
	digest := sha256.Sum256([]byte(identity))
	identifier := hex.EncodeToString(digest[:16])
	expected, blindSpots := networkCoverageSemantics(string(health.CoverageMode))
	return contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        "evt-health-" + identifier,
		IdempotencyKey: sensorID + ":health:" + identifier,
		SensorID:       sensorID,
		Kind:           contracts.EventSensorHealth,
		ObservedAt:     observedAt,
		Observation:    "sensor-runtime/v1",
		Health:         &health,
		Evidence: []contracts.Evidence{{
			ID:         "evidence-health-" + identifier,
			Source:     "sensor-runtime",
			Summary:    "Bounded sensor runtime health and coverage snapshot",
			Confidence: 1,
		}},
		Metadata: map[string]any{
			"expected_visibility": expected,
			"blind_spots":         blindSpots,
			"health_event":        "runtime",
		},
	}
}

type sensorHealthReporter struct {
	cancel    context.CancelFunc
	done      chan struct{}
	emit      func(time.Time, string) error
	now       func() time.Time
	closeOnce sync.Once
	closeErr  error
}

func startSensorHealthReporter(parent context.Context, interval time.Duration, emit func(time.Time, string) error, report func(error)) *sensorHealthReporter {
	if interval <= 0 {
		interval = sensorHealthInterval
	}
	if report == nil {
		report = func(error) {}
	}
	ctx, cancel := context.WithCancel(parent)
	reporter := &sensorHealthReporter{cancel: cancel, done: make(chan struct{}), emit: emit, now: time.Now}
	if err := emit(reporter.now().UTC(), "running"); err != nil {
		report(fmt.Errorf("emit initial sensor health: %w", err))
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer close(reporter.done)
		defer ticker.Stop()
		runSensorHealthLoop(ctx, ticker.C, emit, report)
	}()
	return reporter
}

func (reporter *sensorHealthReporter) Close(state string) error {
	reporter.closeOnce.Do(func() {
		reporter.cancel()
		<-reporter.done
		reporter.closeErr = reporter.emit(reporter.now().UTC(), state)
	})
	return reporter.closeErr
}

func runSensorHealthLoop(ctx context.Context, ticks <-chan time.Time, emit func(time.Time, string) error, report func(error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case observedAt, ok := <-ticks:
			if !ok {
				return
			}
			if err := emit(observedAt.UTC(), "running"); err != nil {
				report(fmt.Errorf("emit periodic sensor health: %w", err))
			}
		}
	}
}

func saturatingAdd(left, right uint64) uint64 {
	if ^uint64(0)-left < right {
		return ^uint64(0)
	}
	return left + right
}
