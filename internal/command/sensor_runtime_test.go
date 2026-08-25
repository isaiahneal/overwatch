package command

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/capture"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/flows"
	"github.com/isaiahneal/overwatch/internal/spool"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestSensorRuntimeHealthIncludesBoundedOperationalMetrics(t *testing.T) {
	startedAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	now := startedAt.Add(10 * time.Second)
	metrics := newSensorRuntimeMetrics(startedAt, 8)
	metrics.Observe(contracts.Event{Kind: contracts.EventNetworkObservation, Packets: 20})
	metrics.Observe(contracts.Event{Kind: contracts.EventSensorHealth, Health: &contracts.SensorHealth{PacketDrops: 4, DecodeFailures: 3}})
	metrics.SetEventQueueEntries(1)
	metrics.ApplyLiveStats(capture.LiveStats{PacketsReceived: 18, PacketsDropped: 2, InterfaceDropped: 3})
	deliveredEvent := contracts.Event{Kind: contracts.EventNetworkObservation, ObservedAt: now.Add(-2500 * time.Millisecond)}
	metrics.MarkDelivered(deliveredEvent, now)
	health := metrics.Health(now, "running", contracts.CoverageHostLocal,
		[]contracts.SensorCapability{contracts.CapabilityPCAPReplay},
		flows.Stats{Current: 3, Capacity: 8, CapacityFlushes: 2},
		spool.Stats{Events: 2, Bytes: 1024, MaxBytes: 4096, Overflows: 5},
	)
	if health.PacketRate != 2 || health.PacketDrops != 5 || health.DecodeFailures != 3 || health.FlowTableEntries != 3 || health.FlowTableCapacity != 8 || health.CapacityFlowFlushes != 2 || health.EventQueueEntries != 1 || health.EventQueueCapacity != 8 || health.SpoolBytes != 1024 || health.SpoolCapacityBytes != 4096 || health.SpoolRejectedEvents != 5 || health.CaptureToIngestionLagMS != 2500 || health.LastSuccessfulDelivery == nil || !health.LastSuccessfulDelivery.Equal(now) {
		t.Fatalf("health snapshot=%+v", health)
	}
}

func TestSensorDeliveryQueueReportsRealBoundedOccupancy(t *testing.T) {
	metrics := newSensorRuntimeMetrics(time.Now(), 2)
	started := make(chan struct{})
	release := make(chan struct{})
	queue := newSensorDeliveryQueue(2, metrics, func(contracts.Event) error {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		return nil
	})
	results := make(chan error, 2)
	go func() { results <- queue.Enqueue(contracts.Event{EventID: "one"}) }()
	<-started
	go func() { results <- queue.Enqueue(contracts.Event{EventID: "two"}) }()
	deadline := time.Now().Add(2 * time.Second)
	for len(queue.events) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(queue.events); got != 1 {
		t.Fatalf("expected one buffered event, got %d", got)
	}
	health := metrics.Health(time.Now(), "running", contracts.CoverageHostLocal, nil, flows.Stats{}, spool.Stats{})
	if health.EventQueueEntries != 1 || health.EventQueueCapacity != 2 {
		t.Fatalf("queue health=%+v", health)
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if err := queue.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSensorDeliveryQueueRejectsBufferedEventsWhenDurableSpoolIsFull(t *testing.T) {
	sensorSpool, err := spool.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	filler := largeValidCommandSpoolEvent("filler-1")
	if err := events.Validate(filler, time.Now().UTC()); err != nil {
		t.Fatalf("full-spool fixture is invalid: %v", err)
	}
	for {
		err := sensorSpool.Enqueue(filler)
		if errors.Is(err, spool.ErrFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	before, err := sensorSpool.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if before.Events < 2 || before.Bytes >= before.MaxBytes {
		t.Fatalf("expected a real bounded spool with recoverable events, stats=%+v", before)
	}

	metrics := newSensorRuntimeMetrics(time.Now(), 3)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	attempted := 0
	transportCalled := false
	delivery := durableSensorDelivery{
		ctx:         context.Background(),
		spool:       sensorSpool,
		replayLimit: 3,
		metrics:     metrics,
		send: func(context.Context, contracts.Event) error {
			transportCalled = true
			return nil
		},
	}
	queue := newSensorDeliveryQueue(3, metrics, func(event contracts.Event) error {
		attempted++
		if attempted == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		return delivery.Deliver(event)
	})

	type enqueueResult struct {
		id  string
		err error
	}
	results := make(chan enqueueResult, 3)
	enqueue := func(id string) {
		results <- enqueueResult{id: id, err: queue.Enqueue(largeValidCommandSpoolEvent(id))}
	}
	go enqueue("queued-1")
	<-firstStarted
	go enqueue("queued-2")
	go enqueue("queued-3")
	deadline := time.Now().Add(2 * time.Second)
	for len(queue.events) != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(queue.events); got != 2 {
		t.Fatalf("expected two buffered events behind the blocked persistence attempt, got %d", got)
	}
	close(releaseFirst)
	for range 3 {
		result := <-results
		if !errors.Is(result.err, spool.ErrFull) {
			t.Errorf("Enqueue(%s) error=%v, want spool.ErrFull", result.id, result.err)
		}
	}
	if err := queue.Close(); !errors.Is(err, spool.ErrFull) {
		t.Fatalf("Close() error=%v, want spool.ErrFull", err)
	}
	if attempted != 1 {
		t.Fatalf("terminal delivery failure must stop attempts for buffered undurable events, attempts=%d", attempted)
	}
	if transportCalled {
		t.Fatal("a full spool reached transport instead of rejecting the newest event")
	}
	after, err := sensorSpool.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if after.Events != before.Events || after.Bytes != before.Bytes || after.Overflows != before.Overflows+1 {
		t.Fatalf("full spool contents changed or buffered events were retried: before=%+v after=%+v", before, after)
	}
	replayed, err := sensorSpool.Replay(context.Background(), func(context.Context, contracts.Event) error { return nil })
	if err != nil || replayed != before.Events {
		t.Fatalf("pre-existing durable evidence was not recoverable: replayed=%d want=%d err=%v", replayed, before.Events, err)
	}
	if err := queue.Enqueue(largeValidCommandSpoolEvent("queued-4")); !errors.Is(err, spool.ErrFull) {
		t.Fatalf("future Enqueue error=%v, want terminal spool.ErrFull", err)
	}
}

func TestDurableSensorDeliverySendsOutageBacklogBeforeNewEvidence(t *testing.T) {
	sensorSpool, err := spool.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"oldest", "older"} {
		if err := sensorSpool.Enqueue(validCommandSpoolEvent(id)); err != nil {
			t.Fatal(err)
		}
	}
	offline := true
	var delivered []string
	var reports int
	delivery := durableSensorDelivery{
		ctx:         context.Background(),
		spool:       sensorSpool,
		replayLimit: 16,
		metrics:     newSensorRuntimeMetrics(time.Now(), 16),
		send: func(_ context.Context, event contracts.Event) error {
			if offline {
				return errors.New("fixture outage")
			}
			delivered = append(delivered, event.EventID)
			return nil
		},
		report: func(error) { reports++ },
	}
	if err := delivery.Deliver(validCommandSpoolEvent("during-outage")); err != nil {
		t.Fatal(err)
	}
	stats, err := sensorSpool.Stats()
	if err != nil || stats.Events != 3 || reports != 1 {
		t.Fatalf("durable outage stats=%+v reports=%d err=%v", stats, reports, err)
	}
	offline = false
	if err := delivery.Deliver(validCommandSpoolEvent("after-recovery")); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(delivered, []string{"oldest", "older", "during-outage", "after-recovery"}) {
		t.Fatalf("recovery delivery order=%v", delivered)
	}
	stats, err = sensorSpool.Stats()
	if err != nil || stats.Events != 0 {
		t.Fatalf("recovered spool stats=%+v err=%v", stats, err)
	}
}

func TestSensorReplayBatchIsStrictlyBounded(t *testing.T) {
	if got := boundedSensorReplayLimit(0); got != 1 {
		t.Fatalf("zero capacity replay limit=%d", got)
	}
	if got := boundedSensorReplayLimit(16); got != 16 {
		t.Fatalf("small capacity replay limit=%d", got)
	}
	if got := boundedSensorReplayLimit(2048); got != sensorReplayBatchLimit {
		t.Fatalf("large capacity replay limit=%d", got)
	}
}

func validCommandSpoolEvent(id string) contracts.Event {
	return contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        id,
		IdempotencyKey: id,
		SensorID:       "sensor",
		Kind:           contracts.EventSensorHealth,
		ObservedAt:     time.Now().UTC(),
		Health:         &contracts.SensorHealth{CaptureState: "running"},
		Evidence:       []contracts.Evidence{{ID: "evidence-" + id, Source: "sensor-test", Summary: "durable sensor delivery fixture", Confidence: 1}},
	}
}

func largeValidCommandSpoolEvent(id string) contracts.Event {
	event := validCommandSpoolEvent(id)
	event.Metadata = make(map[string]any, 64)
	for index := range 64 {
		event.Metadata[fmt.Sprintf("padding_%02d", index)] = strings.Repeat("x", 4096)
	}
	event.Evidence = make([]contracts.Evidence, 64)
	for index := range event.Evidence {
		event.Evidence[index] = contracts.Evidence{
			ID:         fmt.Sprintf("evidence-%s-%02d", id, index),
			Source:     "sensor-test",
			Summary:    strings.Repeat("x", 2048),
			Confidence: 1,
		}
	}
	return event
}

func TestSensorHealthEventIsValidDeterministicAndCarriesCoverageContext(t *testing.T) {
	observedAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	health := contracts.SensorHealth{
		CaptureState:       "running",
		CoverageMode:       contracts.CoverageHostLocal,
		Capabilities:       []contracts.SensorCapability{contracts.CapabilityPCAPReplay},
		FlowTableCapacity:  8,
		EventQueueCapacity: 8,
		SpoolCapacityBytes: 1 << 20,
	}
	first := sensorHealthEvent("sensor-local", observedAt, health)
	second := sensorHealthEvent("sensor-local", observedAt, health)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("health event was nondeterministic:\nfirst=%+v\nsecond=%+v", first, second)
	}
	if err := events.Validate(first, observedAt); err != nil {
		t.Fatalf("health event invalid: %v", err)
	}
	if len(first.Metadata["expected_visibility"].([]string)) == 0 || len(first.Metadata["blind_spots"].([]string)) == 0 {
		t.Fatalf("coverage context missing: %+v", first.Metadata)
	}
}

func TestSensorHealthLoopEmitsEachTickAndReportsErrors(t *testing.T) {
	ticks := make(chan time.Time, 2)
	first := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	ticks <- first
	ticks <- first.Add(time.Minute)
	close(ticks)
	var observed []time.Time
	runSensorHealthLoop(context.Background(), ticks, func(at time.Time, state string) error {
		if state != "running" {
			t.Fatalf("state=%q", state)
		}
		observed = append(observed, at)
		return nil
	}, func(err error) { t.Fatalf("unexpected report: %v", err) })
	if !reflect.DeepEqual(observed, []time.Time{first, first.Add(time.Minute)}) {
		t.Fatalf("observed ticks=%v", observed)
	}
}

func TestSensorHealthReporterEmitsInitialAndFinalWithoutRecursion(t *testing.T) {
	var states []string
	reporter := startSensorHealthReporter(context.Background(), time.Hour, func(_ time.Time, state string) error {
		states = append(states, state)
		return nil
	}, func(err error) { t.Fatalf("unexpected report: %v", err) })
	if err := reporter.Close("stopped"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(states, []string{"running", "stopped"}) {
		t.Fatalf("health states=%v", states)
	}
}
