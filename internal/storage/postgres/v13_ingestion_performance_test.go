package postgres

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

// BenchmarkV13ControlPlaneFlowIngest measures the complete PostgreSQL control-
// plane path: validation, identity resolution, flow persistence, bounded search
// indexing, behavioral baselines, detections, and investigation correlation.
//
// Each benchmark operation is one fixed-size batch. The sub-benchmarks are
// intentionally independently selectable so the 100k case is opt-in during
// focused performance work. `make benchmark-db-full` runs all three scales;
// one scale can be selected directly, for example:
//
//	go test -run '^$' -bench '^BenchmarkV13ControlPlaneFlowIngest$/events_1000$' -benchtime=1x ./internal/storage/postgres
//
// Events are generated one at a time and the isolated schema is truncated
// between benchmark operations, bounding process and database growth to the
// selected batch size even if the Go benchmark harness raises b.N.
func BenchmarkV13ControlPlaneFlowIngest(b *testing.B) {
	for _, eventCount := range []int{1_000, 10_000, 100_000} {
		b.Run(fmt.Sprintf("events_%d", eventCount), func(b *testing.B) {
			b.StopTimer()
			store, ctx := newV12PerformanceStore(b)
			baseTime := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
			b.ResetTimer()
			b.ReportAllocs()

			for iteration := 0; iteration < b.N; iteration++ {
				resetV13IngestionBenchmarkStore(b, ctx, store)
				b.StartTimer()
				for index := 0; index < eventCount; index++ {
					result, err := store.Ingest(ctx, v13IngestionBenchmarkEvent(index, baseTime))
					if err != nil {
						b.Fatalf("ingest event %d/%d: %v", index+1, eventCount, err)
					}
					if result.Duplicate || result.FlowID == "" {
						b.Fatalf("ingest event %d/%d returned duplicate=%v flow_id=%q", index+1, eventCount, result.Duplicate, result.FlowID)
					}
				}
				b.StopTimer()
				verifyV13IngestionBenchmarkBatch(b, ctx, store, eventCount)
			}

			b.ReportMetric(float64(eventCount), "events/op")
			if elapsed := b.Elapsed(); elapsed > 0 {
				b.ReportMetric(float64(eventCount*b.N)/elapsed.Seconds(), "events/s")
			}
		})
	}
}

func v13IngestionBenchmarkEvent(index int, baseTime time.Time) contracts.Event {
	const (
		sensorID  = "sensor-v13-ingestion-benchmark"
		sourceIP  = "192.168.50.10"
		sourceMAC = "02:00:00:00:13:10"
	)
	destinationOctet := index%20 + 1
	destinationIP := fmt.Sprintf("198.51.100.%d", destinationOctet)
	destinationPort := uint16(443)
	if index%100 == 0 {
		// A bounded recurring signal exercises detection deduplication and
		// investigation correlation without making every fixture event risky.
		destinationIP = "198.51.100.1"
		destinationPort = 4444
	}
	sourcePort := uint16(40_000 + index%20_000)
	metadata := map[string]any{
		"adapter_flow_id":         fmt.Sprintf("v13-session-%06d", index),
		"flow_initiator_ip":       sourceIP,
		"flow_initiator_port":     sourcePort,
		"flow_initiator_inferred": false,
	}
	if index%10 == 0 {
		metadata["tls_server_name"] = fmt.Sprintf("edge-%02d.benchmark.example", destinationOctet)
	}

	return contracts.Event{
		SchemaVersion:   contracts.SchemaVersion,
		EventID:         fmt.Sprintf("v13-ingest-event-%06d", index),
		IdempotencyKey:  fmt.Sprintf("v13-ingest-idempotency-%06d", index),
		SensorID:        sensorID,
		Kind:            contracts.EventNetworkObservation,
		ObservedAt:      baseTime.Add(time.Duration(index) * time.Millisecond),
		Interface:       "benchmark0",
		IPVersion:       4,
		Transport:       "tcp",
		Source:          contracts.Endpoint{MAC: sourceMAC, IP: sourceIP, Port: sourcePort, Hostname: "lab-workstation.local"},
		Destination:     contracts.Endpoint{IP: destinationIP, Port: destinationPort},
		Packets:         uint64(2 + index%7),
		Bytes:           uint64(512 + index%4_096),
		TCPFlags:        0x12,
		Direction:       "outbound",
		Observation:     "v13-control-plane-benchmark",
		CaptureComplete: true,
		Evidence: []contracts.Evidence{{
			ID:         "v13-ingestion-benchmark-evidence",
			Source:     "integration-benchmark",
			Summary:    "Deterministic metadata-only flow fixture",
			Confidence: 1,
		}},
		Metadata: metadata,
	}
}

func resetV13IngestionBenchmarkStore(tb testing.TB, ctx context.Context, store *Store) {
	tb.Helper()
	_, err := store.pool.Exec(ctx, `DO $benchmark$
	DECLARE tables_to_truncate text;
	BEGIN
		SELECT string_agg(format('%I.%I', schemaname, tablename), ',')
		INTO tables_to_truncate
		FROM pg_tables
		WHERE schemaname=current_schema()
			AND tablename NOT IN ('schema_migrations','local_enrichment_activation_state');
		IF tables_to_truncate IS NOT NULL THEN
			EXECUTE 'TRUNCATE TABLE '||tables_to_truncate||' RESTART IDENTITY CASCADE';
		END IF;
	END
	$benchmark$`)
	if err != nil {
		tb.Fatalf("reset v1.3 ingestion benchmark schema: %v", err)
	}
}

func TestV13IngestionBenchmarkResetPreservesActivationSingleton(t *testing.T) {
	store, ctx := newV12PerformanceStore(t)
	resetV13IngestionBenchmarkStore(t, ctx, store)

	var rows, activation int
	var digest string
	if err := store.pool.QueryRow(ctx, `SELECT count(*),max(activation_order),max(dataset_digest)
		FROM local_enrichment_activation_state WHERE singleton`).Scan(&rows, &activation, &digest); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || activation != 0 || digest != "" {
		t.Fatalf("activation singleton rows=%d order=%d digest=%q", rows, activation, digest)
	}
}

func verifyV13IngestionBenchmarkBatch(tb testing.TB, ctx context.Context, store *Store, eventCount int) {
	tb.Helper()
	var observations, flows, distinctFlowKeys int
	if err := store.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM observations),
		(SELECT count(*) FROM flows),
		(SELECT count(DISTINCT flow_key) FROM flows)`).Scan(&observations, &flows, &distinctFlowKeys); err != nil {
		tb.Fatalf("verify v1.3 ingestion benchmark rows: %v", err)
	}
	if observations != eventCount || flows != eventCount || distinctFlowKeys != eventCount {
		tb.Fatalf("ingestion rows observations=%d flows=%d distinct_flow_keys=%d want=%d each", observations, flows, distinctFlowKeys, eventCount)
	}

	expectedOccurrences := (eventCount + 99) / 100
	var detectionCount, occurrenceCount int
	if err := store.pool.QueryRow(ctx, `SELECT count(*),COALESCE(max(occurrence_count),0)
		FROM detections WHERE rule_id='network.suspicious_egress_port'`).Scan(&detectionCount, &occurrenceCount); err != nil {
		tb.Fatalf("verify recurring v1.3 benchmark detection: %v", err)
	}
	if detectionCount != 1 || occurrenceCount != expectedOccurrences {
		tb.Fatalf("recurring detection rows=%d occurrences=%d want rows=1 occurrences=%d", detectionCount, occurrenceCount, expectedOccurrences)
	}

	var correlatedInvestigations int
	if err := store.pool.QueryRow(ctx, `SELECT count(DISTINCT i.id)
		FROM investigations i
		JOIN investigation_evidence e ON e.investigation_id=i.id
		JOIN detections d ON d.id=e.detection_id
		WHERE d.rule_id='network.suspicious_egress_port'`).Scan(&correlatedInvestigations); err != nil {
		tb.Fatalf("verify v1.3 benchmark correlation: %v", err)
	}
	if correlatedInvestigations != 1 {
		tb.Fatalf("correlated high-risk egress investigations=%d want=1", correlatedInvestigations)
	}
}
