package flows

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/isaiahneal/overcast/pkg/contracts"
)

func flowEvent(at time.Time, source, destination string, sourcePort, destinationPort uint16) contracts.Event {
	return contracts.Event{SchemaVersion: 1, SensorID: "sensor-test", Kind: contracts.EventNetworkObservation, ObservedAt: at, Transport: "tcp", Source: contracts.Endpoint{IP: source, Port: sourcePort}, Destination: contracts.Endpoint{IP: destination, Port: destinationPort}, Packets: 1, Bytes: 100, Direction: "east-west", Observation: "pcap", Evidence: []contracts.Evidence{}}
}

func TestAggregatorBidirectionalAndDeterministicReplay(t *testing.T) {
	start := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	aggregator, err := New(4, time.Minute, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []contracts.Event{
		flowEvent(start, "192.168.1.10", "192.168.1.20", 50000, 443),
		flowEvent(start.Add(time.Second), "192.168.1.20", "192.168.1.10", 443, 50000),
	} {
		if _, err := aggregator.Add(event); err != nil {
			t.Fatal(err)
		}
	}
	flushed := aggregator.FlushAll()
	if len(flushed) != 2 || flushed[0].Packets != 1 || flushed[1].Packets != 1 || flushed[0].IdempotencyKey == flushed[1].IdempotencyKey {
		t.Fatalf("unexpected flush: %#v", flushed)
	}
	second, _ := New(4, time.Minute, 5*time.Minute)
	_, _ = second.Add(flowEvent(start, "192.168.1.10", "192.168.1.20", 50000, 443))
	_, _ = second.Add(flowEvent(start.Add(time.Second), "192.168.1.20", "192.168.1.10", 443, 50000))
	again := second.FlushAll()
	if flushed[0].IdempotencyKey != again[0].IdempotencyKey || flushed[1].IdempotencyKey != again[1].IdempotencyKey {
		t.Fatal("identical replay did not produce stable idempotency keys")
	}
}

func TestAggregatorBackpressureAndIdleFlush(t *testing.T) {
	start := time.Now().UTC()
	aggregator, _ := New(1, time.Second, time.Minute)
	_, _ = aggregator.Add(flowEvent(start, "10.0.0.1", "10.0.0.2", 1, 2))
	if _, err := aggregator.Add(flowEvent(start.Add(time.Millisecond), "10.0.0.3", "10.0.0.4", 3, 4)); !errors.Is(err, ErrTableFull) {
		t.Fatalf("error=%v want ErrTableFull", err)
	}
	flushed, err := aggregator.Add(flowEvent(start.Add(2*time.Second), "10.0.0.3", "10.0.0.4", 3, 4))
	if err != nil || len(flushed) != 1 || aggregator.Len() != 1 {
		t.Fatalf("flushed=%d len=%d err=%v", len(flushed), aggregator.Len(), err)
	}
}

func BenchmarkAggregatorUpdate(b *testing.B) {
	aggregator, _ := New(4096, time.Minute, 5*time.Minute)
	event := flowEvent(time.Unix(1_700_000_000, 0).UTC(), "192.168.1.10", "1.1.1.1", 50000, 443)
	b.ReportAllocs()
	for index := 0; index < b.N; index++ {
		event.ObservedAt = event.ObservedAt.Add(time.Microsecond)
		if _, err := aggregator.Add(event); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAggregateSerialization(b *testing.B) {
	start := time.Unix(1_700_000_000, 0).UTC()
	events := make([]contracts.Event, 0, 256)
	for index := 0; index < 256; index++ {
		events = append(events, flowEvent(start, "192.168.1.10", "1.1.1.1", uint16(40000+index), 443))
	}
	b.ReportAllocs()
	for index := 0; index < b.N; index++ {
		if _, err := json.Marshal(events); err != nil {
			b.Fatal(err)
		}
	}
}
