package flows

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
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
	if flushed[0].CommunityID == "" || flushed[0].CommunityID != flushed[1].CommunityID || flushed[0].Metadata["community_id"] != flushed[0].CommunityID {
		t.Fatalf("native bidirectional flow lacks interoperable Community ID: %#v", flushed)
	}
	second, _ := New(4, time.Minute, 5*time.Minute)
	_, _ = second.Add(flowEvent(start, "192.168.1.10", "192.168.1.20", 50000, 443))
	_, _ = second.Add(flowEvent(start.Add(time.Second), "192.168.1.20", "192.168.1.10", 443, 50000))
	again := second.FlushAll()
	if flushed[0].IdempotencyKey != again[0].IdempotencyKey || flushed[1].IdempotencyKey != again[1].IdempotencyKey {
		t.Fatal("identical replay did not produce stable idempotency keys")
	}
}

func TestAggregatorPreservesObservedInitiatorAcrossCanonicalDirections(t *testing.T) {
	start := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	aggregator, _ := New(4, time.Minute, 5*time.Minute)
	first := flowEvent(start, "192.168.1.20", "192.168.1.10", 50000, 443)
	first.TCPFlags = 16
	reply := flowEvent(start.Add(time.Second), "192.168.1.10", "192.168.1.20", 443, 50000)
	reply.TCPFlags = 16
	_, _ = aggregator.Add(first)
	_, _ = aggregator.Add(reply)

	flushed := aggregator.FlushAll()
	if len(flushed) != 2 {
		t.Fatalf("flush count=%d want 2", len(flushed))
	}
	for _, event := range flushed {
		if event.Metadata["flow_initiator_ip"] != "192.168.1.20" || event.Metadata["flow_initiator_port"] != 50000 || event.Metadata["flow_initiator_inferred"] != true {
			t.Fatalf("initiator metadata=%#v", event.Metadata)
		}
	}
	if flushed[0].Source.IP != "192.168.1.10" || flushed[1].Source.IP != "192.168.1.20" {
		t.Fatalf("canonical directions were not emitted consistently: %#v", flushed)
	}
}

func TestAggregatorRepairsInferredInitiatorFromTCPSYN(t *testing.T) {
	start := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	aggregator, _ := New(4, time.Minute, 5*time.Minute)
	midstream := flowEvent(start, "192.168.1.20", "192.168.1.10", 443, 50000)
	midstream.TCPFlags = 16
	syn := flowEvent(start.Add(time.Second), "192.168.1.10", "192.168.1.20", 50000, 443)
	syn.TCPFlags = 2
	_, _ = aggregator.Add(midstream)
	_, _ = aggregator.Add(syn)

	for _, event := range aggregator.FlushAll() {
		if event.Metadata["flow_initiator_ip"] != "192.168.1.10" || event.Metadata["flow_initiator_inferred"] != false {
			t.Fatalf("initiator metadata was not repaired: %#v", event.Metadata)
		}
	}
}

func TestAggregatorLaterPacketProtocolMetadataSurvivesBoundedFlush(t *testing.T) {
	start := time.Date(2026, 8, 25, 5, 0, 0, 0, time.UTC)

	t.Run("dns answer", func(t *testing.T) {
		aggregator, _ := New(4, time.Minute, 5*time.Minute)
		query := flowEvent(start, "192.168.50.10", "192.168.50.1", 53000, 53)
		query.Transport = "udp"
		query.Metadata = map[string]any{
			"dns_id":            uint16(42),
			"dns_response":      false,
			"dns_response_code": "query-placeholder",
			"dns_question":      "updates.example.test",
			"dns_question_type": "A",
		}
		if _, err := aggregator.Add(query); err != nil {
			t.Fatal(err)
		}

		for index := 0; index < maximumFlowDNSResolutions+10; index++ {
			resolutionIndex := index
			if index == 1 {
				resolutionIndex = 0 // a retransmitted answer must not consume the cap
			}
			resolution := map[string]any{
				"domain":  fmt.Sprintf("host-%02d.example.test", resolutionIndex),
				"address": fmt.Sprintf("203.0.113.%d", resolutionIndex+10),
				"ttl":     uint32(60 + resolutionIndex),
			}
			if index == 1 {
				resolution["domain"] = "HOST-00.EXAMPLE.TEST."
				resolution["ttl"] = uint32(30)
			}
			answer := flowEvent(start.Add(time.Duration(index+1)*time.Millisecond), "192.168.50.1", "192.168.50.10", 53, 53000)
			answer.Transport = "udp"
			answer.Metadata = map[string]any{
				"dns_response":                     true,
				"dns_response_code":                "NOERROR",
				"dns_resolutions":                  []map[string]any{resolution},
				"payload":                          "must-not-survive-aggregation",
				fmt.Sprintf("arbitrary_%d", index): []any{strings.Repeat("x", 4096)},
				"flow_initiator_ip":                "203.0.113.250",
			}
			if _, err := aggregator.Add(answer); err != nil {
				t.Fatal(err)
			}
			resolution["domain"] = "mutated-after-add.example"
		}

		flushed := aggregator.FlushAll()
		if len(flushed) != 2 {
			t.Fatalf("flush count=%d want 2", len(flushed))
		}
		for _, event := range flushed {
			if event.Metadata["dns_question"] != "updates.example.test" || event.Metadata["dns_question_type"] != "A" || event.Metadata["dns_response"] != true || event.Metadata["dns_response_code"] != "NOERROR" {
				t.Fatalf("DNS protocol facts were not merged: %#v", event.Metadata)
			}
			merged, ok := event.Metadata["dns_resolutions"].([]map[string]any)
			if !ok || len(merged) != maximumFlowDNSResolutions {
				t.Fatalf("DNS resolutions=%#v want %d bounded unique items", event.Metadata["dns_resolutions"], maximumFlowDNSResolutions)
			}
			if merged[0]["domain"] != "host-00.example.test" || merged[0]["address"] != "203.0.113.10" || merged[0]["ttl"] != 60 {
				t.Fatalf("first DNS resolution was not copied canonically: %#v", merged[0])
			}
			if event.Metadata["flow_initiator_ip"] != query.Source.IP || event.Metadata["flow_initiator_port"] != int(query.Source.Port) {
				t.Fatalf("first-packet initiator was overwritten: %#v", event.Metadata)
			}
			if _, exists := event.Metadata["payload"]; exists {
				t.Fatalf("payload-shaped metadata crossed the privacy boundary: %#v", event.Metadata)
			}
			for key := range event.Metadata {
				if strings.HasPrefix(key, "arbitrary_") {
					t.Fatalf("arbitrary later metadata grew the flow: %#v", event.Metadata)
				}
			}
		}
	})

	t.Run("tls client hello", func(t *testing.T) {
		aggregator, _ := New(4, time.Minute, 5*time.Minute)
		syn := flowEvent(start, "192.168.50.10", "203.0.113.30", 53125, 443)
		syn.TCPFlags = 2
		if _, err := aggregator.Add(syn); err != nil {
			t.Fatal(err)
		}
		clientHello := flowEvent(start.Add(time.Millisecond), syn.Source.IP, syn.Destination.IP, syn.Source.Port, syn.Destination.Port)
		clientHello.TCPFlags = 16
		clientHello.CommunityID = "1:later-packet-community-id"
		clientHello.JA4 = "t13d1516h2_later_packet"
		clientHello.Metadata = map[string]any{
			"application_protocol": "tls",
			"tls_client_hello":     true,
			"tls_server_name":      "updates.example.test",
			"ja4":                  "must-not-override-typed-ja4",
			"flow_initiator_ip":    "203.0.113.30",
		}
		if _, err := aggregator.Add(clientHello); err != nil {
			t.Fatal(err)
		}
		conflicting := clientHello
		conflicting.ObservedAt = start.Add(2 * time.Millisecond)
		conflicting.JA4 = "t13d1516h2_conflicting"
		conflicting.Metadata = map[string]any{"tls_server_name": "later-conflict.example.test"}
		if _, err := aggregator.Add(conflicting); err != nil {
			t.Fatal(err)
		}

		flushed := aggregator.FlushAll()
		if len(flushed) != 1 {
			t.Fatalf("TLS flush count=%d want 1", len(flushed))
		}
		event := flushed[0]
		if event.Metadata["tls_server_name"] != "updates.example.test" || event.Metadata["application_protocol"] != "tls" || event.Metadata["tls_client_hello"] != true {
			t.Fatalf("later ClientHello facts were lost: %#v", event.Metadata)
		}
		if event.JA4 != clientHello.JA4 || event.Metadata["ja4"] != clientHello.JA4 {
			t.Fatalf("later typed JA4 was lost: typed=%q metadata=%#v", event.JA4, event.Metadata)
		}
		if event.CommunityID == "" || event.CommunityID == clientHello.CommunityID || event.Metadata["community_id"] != event.CommunityID {
			t.Fatalf("canonical first flow Community ID was not preserved: %#v", event)
		}
		if event.Metadata["flow_initiator_ip"] != syn.Source.IP || event.Metadata["flow_initiator_inferred"] != false {
			t.Fatalf("reliable SYN initiator was overwritten: %#v", event.Metadata)
		}
	})
}

func TestAggregatorCapacityFlushesLeastRecentlyActive(t *testing.T) {
	start := time.Date(2026, 8, 25, 1, 0, 0, 0, time.UTC)
	aggregator, _ := New(2, time.Hour, 2*time.Hour)
	oldest := flowEvent(start, "10.0.0.1", "10.0.0.2", 1001, 443)
	recent := flowEvent(start, "10.0.0.3", "10.0.0.4", 1002, 443)
	_, _ = aggregator.Add(oldest)
	_, _ = aggregator.Add(recent)
	recent.ObservedAt = start.Add(time.Minute)
	_, _ = aggregator.Add(recent)

	flushed, err := aggregator.Add(flowEvent(start.Add(2*time.Minute), "10.0.0.5", "10.0.0.6", 1003, 443))
	if err != nil || len(flushed) != 1 {
		t.Fatalf("capacity add flushed=%d err=%v", len(flushed), err)
	}
	if flushed[0].Source.IP != oldest.Source.IP || flushed[0].Destination.IP != oldest.Destination.IP {
		t.Fatalf("capacity flush selected %#v, want least-recently-active flow", flushed[0])
	}
	assertFlushSemantics(t, flushed, FlushReasonCapacity, true, false)
	stats := aggregator.Stats()
	if stats.Current != 2 || stats.Capacity != 2 || stats.Utilization != 1 || stats.CapacityFlushes != 1 {
		t.Fatalf("stats=%+v", stats)
	}
}

func TestAggregatorCapacityFlushPreservesBothDirections(t *testing.T) {
	start := time.Date(2026, 8, 25, 2, 0, 0, 0, time.UTC)
	aggregator, _ := New(1, time.Hour, 2*time.Hour)
	forward := flowEvent(start, "10.0.0.10", "10.0.0.20", 50000, 443)
	forward.Packets, forward.Bytes = 3, 300
	reverse := flowEvent(start.Add(time.Second), "10.0.0.20", "10.0.0.10", 443, 50000)
	reverse.Packets, reverse.Bytes = 2, 900
	_, _ = aggregator.Add(forward)
	_, _ = aggregator.Add(reverse)

	flushed, err := aggregator.Add(flowEvent(start.Add(2*time.Second), "10.0.0.30", "10.0.0.40", 50001, 53))
	if err != nil || len(flushed) != 2 {
		t.Fatalf("capacity direction flush=%#v err=%v", flushed, err)
	}
	if flushed[0].Source.IP != "10.0.0.10" || flushed[0].Packets != 3 || flushed[1].Source.IP != "10.0.0.20" || flushed[1].Packets != 2 {
		t.Fatalf("direction totals were not preserved: %#v", flushed)
	}
	assertFlushSemantics(t, flushed, FlushReasonCapacity, true, false)
}

func TestAggregatorCapacityDoesNotDiscardZeroCounterObservation(t *testing.T) {
	start := time.Date(2026, 8, 25, 2, 30, 0, 0, time.UTC)
	aggregator, _ := New(1, time.Hour, 2*time.Hour)
	zero := flowEvent(start, "10.0.0.10", "10.0.0.20", 50000, 443)
	zero.Packets, zero.Bytes = 0, 0
	_, _ = aggregator.Add(zero)
	flushed, err := aggregator.Add(flowEvent(start.Add(time.Second), "10.0.0.30", "10.0.0.40", 50001, 53))
	if err != nil || len(flushed) != 1 || flushed[0].Packets != 0 || flushed[0].Bytes != 0 {
		t.Fatalf("zero-counter capacity observation was discarded: %#v err=%v", flushed, err)
	}
	assertFlushSemantics(t, flushed, FlushReasonCapacity, true, false)
}

func TestAggregatorTimeoutAndShutdownSemantics(t *testing.T) {
	start := time.Date(2026, 8, 25, 3, 0, 0, 0, time.UTC)
	idleAggregator, _ := New(2, time.Minute, 5*time.Minute)
	_, _ = idleAggregator.Add(flowEvent(start, "10.0.0.1", "10.0.0.2", 1, 2))
	idle := idleAggregator.FlushExpired(start.Add(time.Minute))
	assertFlushSemantics(t, idle, FlushReasonIdleTimeout, false, true)

	activeAggregator, _ := New(2, 2*time.Minute, 5*time.Minute)
	activeEvent := flowEvent(start, "10.0.0.3", "10.0.0.4", 3, 4)
	_, _ = activeAggregator.Add(activeEvent)
	for minute := 1; minute <= 4; minute++ {
		activeEvent.ObservedAt = start.Add(time.Duration(minute) * time.Minute)
		_, _ = activeAggregator.Add(activeEvent)
	}
	active := activeAggregator.FlushExpired(start.Add(5 * time.Minute))
	assertFlushSemantics(t, active, FlushReasonActiveTimeout, true, false)

	shutdownAggregator, _ := New(2, time.Minute, 5*time.Minute)
	_, _ = shutdownAggregator.Add(flowEvent(start, "10.0.0.5", "10.0.0.6", 5, 6))
	shutdown := shutdownAggregator.FlushAll()
	assertFlushSemantics(t, shutdown, FlushReasonShutdown, true, false)
	if repeated := shutdownAggregator.FlushAll(); len(repeated) != 0 {
		t.Fatalf("second shutdown flush emitted duplicate events: %#v", repeated)
	}

	manualAggregator, _ := New(2, time.Minute, 5*time.Minute)
	_, _ = manualAggregator.Add(flowEvent(start, "10.0.0.7", "10.0.0.8", 7, 8))
	manual := manualAggregator.FlushManual()
	assertFlushSemantics(t, manual, FlushReasonManual, true, false)
}

func TestAggregatorCapacityTieBreakAndIdempotenceAreDeterministic(t *testing.T) {
	start := time.Date(2026, 8, 25, 4, 0, 0, 0, time.UTC)
	play := func() []contracts.Event {
		aggregator, _ := New(2, time.Hour, 2*time.Hour)
		_, _ = aggregator.Add(flowEvent(start, "10.0.0.4", "10.0.0.5", 4, 5))
		_, _ = aggregator.Add(flowEvent(start, "10.0.0.1", "10.0.0.2", 1, 2))
		flushed, err := aggregator.Add(flowEvent(start.Add(time.Second), "10.0.0.7", "10.0.0.8", 7, 8))
		if err != nil {
			t.Fatal(err)
		}
		return flushed
	}
	first, second := play(), play()
	if len(first) != 1 || len(second) != 1 || first[0].IdempotencyKey != second[0].IdempotencyKey {
		t.Fatalf("capacity replay was not idempotent: %#v %#v", first, second)
	}
	if first[0].Source.IP != "10.0.0.1" {
		t.Fatalf("equal-time tie break selected %s", first[0].Source.IP)
	}
}

func assertFlushSemantics(t *testing.T, events []contracts.Event, reason string, partial, complete bool) {
	t.Helper()
	if len(events) == 0 {
		t.Fatalf("no events emitted for %s flush", reason)
	}
	for _, event := range events {
		if event.Metadata["flush_reason"] != reason || event.Metadata["partial"] != partial || event.Metadata["capture_complete"] != complete {
			t.Fatalf("flush metadata=%#v want reason=%s partial=%v complete=%v", event.Metadata, reason, partial, complete)
		}
		if event.FlushReason != reason || event.Partial != partial || event.CaptureComplete != complete {
			t.Fatalf("flush fields reason=%s partial=%v complete=%v", event.FlushReason, event.Partial, event.CaptureComplete)
		}
	}
}

func TestBoundedFlowTTLPreservesExplicitZero(t *testing.T) {
	if got := boundedFlowTTL(0); got != 0 {
		t.Fatalf("explicit zero TTL=%d, want 0", got)
	}
	if got := boundedFlowTTL(nil); got != 300 {
		t.Fatalf("missing TTL=%d, want fallback 300", got)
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
