package postgres

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestV13ManagedPSLRuntimeConsumersPreserveHistoricalState(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	publicSuffixPath := t.TempDir() + "/public_suffix_list.dat"
	writeSuffixes := func(contents string) {
		t.Helper()
		if err := os.WriteFile(publicSuffixPath, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := store.ConfigureLocalEnrichment(config.Enrichment{
			PublicSuffix:    config.DatasetFile{Path: publicSuffixPath, Source: "runtime integration fixture"},
			MaxDatasetBytes: 1 << 20,
		}); err != nil {
			t.Fatal(err)
		}
	}
	writeSuffixes("test\n")

	baseTime := time.Date(2026, 8, 25, 14, 0, 0, 0, time.UTC)
	makeEvent := func(id, mac, sourceIP string, sourcePort, destinationPort uint16, at time.Time, metadata map[string]any) contracts.Event {
		return contracts.Event{
			SchemaVersion: contracts.SchemaVersion, EventID: id, IdempotencyKey: "fixture:" + id,
			SensorID: "sensor-managed-psl-runtime", Kind: contracts.EventNetworkObservation, ObservedAt: at,
			Interface: "en0", IPVersion: 4, Transport: "tcp", Direction: "outbound",
			Source: contracts.Endpoint{MAC: mac, IP: sourceIP, Port: sourcePort}, Destination: contracts.Endpoint{IP: "203.0.113.90", Port: destinationPort},
			Packets: 1, Bytes: 128, Observation: "managed-psl-runtime-fixture",
			Evidence: []contracts.Evidence{{ID: "evidence-" + id, Source: "fixture", Summary: "managed PSL runtime regression", Confidence: 1}},
			Metadata: metadata,
		}
	}

	var baselineAssetID string
	for index := 0; index < 5; index++ {
		event := makeEvent("managed-baseline-"+string(rune('a'+index)), "02:00:00:00:71:01", "192.168.71.10", 51001, 443, baseTime.Add(time.Duration(index)*time.Second), map[string]any{"tls_server_name": "api.edge.managed.test"})
		result, err := store.Ingest(ctx, event)
		if err != nil {
			t.Fatalf("ingest historical baseline %d: %v", index, err)
		}
		baselineAssetID = result.AssetID
	}

	firstTunnelQuery := "abcdefghijklmnopqrstuvwxyz0123456789abcdefghi.api.edge.managed.test"
	if !dnsTunnelLike(firstTunnelQuery) {
		t.Fatal("DNS tunnel fixture does not meet the deterministic rule")
	}
	firstTunnel := makeEvent("managed-dns-tunnel-old", "02:00:00:00:71:02", "192.168.71.11", 52001, 53, baseTime.Add(10*time.Second), map[string]any{"dns_question": firstTunnelQuery})
	firstTunnel.Transport = "udp"
	if _, err := store.Ingest(ctx, firstTunnel); err != nil {
		t.Fatalf("ingest historical DNS tunnel detection: %v", err)
	}

	writeSuffixes("test\n*.managed.test\n")
	if managed, legacy := store.registrableDomainHints("api.edge.managed.test"); managed != "api.edge.managed.test" || legacy != "managed.test" {
		t.Fatalf("reloaded runtime hints managed=%q legacy=%q", managed, legacy)
	}
	sixth := makeEvent("managed-baseline-after-reload", "02:00:00:00:71:01", "192.168.71.10", 51001, 443, baseTime.Add(20*time.Second), map[string]any{"tls_server_name": "api.edge.managed.test"})
	if _, err := store.Ingest(ctx, sixth); err != nil {
		t.Fatalf("ingest baseline after managed PSL reload: %v", err)
	}

	var stateJSON []byte
	if err := store.Pool().QueryRow(ctx, `SELECT state FROM behavioral_baselines WHERE asset_id=$1 AND dimension='registrable-domains'`, baselineAssetID).Scan(&stateJSON); err != nil {
		t.Fatal(err)
	}
	var state baselineState
	if err := json.Unmarshal(stateJSON, &state); err != nil {
		t.Fatal(err)
	}
	if state.Values["managed.test"] != 5 || state.Values["api.edge.managed.test"] != 1 {
		t.Fatalf("managed baseline state=%v", state.Values)
	}
	var noveltyDetections int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM detections WHERE rule_id='network.new_domain_for_asset' AND asset_id=$1`, baselineAssetID).Scan(&noveltyDetections); err != nil || noveltyDetections != 0 {
		t.Fatalf("PSL reload invented domain novelty detections=%d err=%v", noveltyDetections, err)
	}

	secondTunnelQuery := firstTunnelQuery
	secondTunnel := makeEvent("managed-dns-tunnel-new", "02:00:00:00:71:02", "192.168.71.11", 52002, 53, baseTime.Add(21*time.Second), map[string]any{"dns_question": secondTunnelQuery})
	secondTunnel.Transport = "udp"
	if _, err := store.Ingest(ctx, secondTunnel); err != nil {
		t.Fatalf("ingest DNS tunnel detection after managed PSL reload: %v", err)
	}
	var detectionCount, occurrenceCount int
	var dedupKey string
	if err := store.Pool().QueryRow(ctx, `SELECT count(*),max(occurrence_count),max(dedup_key) FROM detections WHERE rule_id='network.dns_tunnel_pattern'`).Scan(&detectionCount, &occurrenceCount, &dedupKey); err != nil {
		t.Fatal(err)
	}
	if detectionCount != 1 || occurrenceCount != 2 || dedupKey != "network.dns_tunnel_pattern:sensor-managed-psl-runtime:managed.test" {
		t.Fatalf("historical DNS detection count=%d occurrences=%d key=%q", detectionCount, occurrenceCount, dedupKey)
	}
}
