package postgres

import (
	"fmt"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestV12InfrastructureVolumeRoleAndServiceDetectionsHaveExecutablePaths(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	store.ConfigureDetections(config.Default().Detections.Rules)
	base := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	makeEvent := func(index int, destination string, port uint16, bytes uint64) contracts.Event {
		return contracts.Event{
			SchemaVersion: contracts.SchemaVersion, EventID: fmt.Sprintf("evt-v12-intel-%03d", index), IdempotencyKey: fmt.Sprintf("idem-v12-intel-%03d", index), SensorID: "sensor-v12-intel", Kind: contracts.EventNetworkObservation,
			ObservedAt: base.Add(time.Duration(index) * time.Minute), Interface: "en0", IPVersion: 4, Transport: "udp", Source: contracts.Endpoint{MAC: "00:11:22:33:44:55", IP: "192.168.50.10"}, Destination: contracts.Endpoint{IP: destination, Port: port}, Packets: 1, Bytes: bytes, Direction: "outbound", Observation: "fixture", Evidence: []contracts.Evidence{{ID: fmt.Sprintf("evidence-%03d", index), Source: "fixture", Summary: "Deterministic intelligence fixture", Confidence: 1}}, Metadata: map[string]any{"dns_question": "example.test", "dns_response": false},
		}
	}
	var assetID string
	for index := 1; index <= 3; index++ {
		result, err := store.Ingest(ctx, makeEvent(index, "192.168.50.1", 53, 1000))
		if err != nil {
			t.Fatal(err)
		}
		assetID = result.AssetID
	}
	if _, err := store.Ingest(ctx, makeEvent(4, "192.168.50.2", 53, 1000)); err != nil {
		t.Fatal(err)
	}
	assertDetectionRuleCount(t, store, "network.dns_server_changed", 1)

	for index := 5; index <= 14; index++ {
		if _, err := store.Ingest(ctx, makeEvent(index, "203.0.113.10", 443, 1000)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Ingest(ctx, makeEvent(15, "203.0.113.10", 443, 2<<20)); err != nil {
		t.Fatal(err)
	}
	assertDetectionRuleCount(t, store, "network.large_egress_deviation", 1)

	if _, err := store.UpdateAssetRole(ctx, assetID, "iot", "operator", "fixture"); err != nil {
		t.Fatal(err)
	}
	roleEvent := makeEvent(16, "203.0.113.11", 22, 1200)
	roleEvent.Transport = "tcp"
	if _, err := store.Ingest(ctx, roleEvent); err != nil {
		t.Fatal(err)
	}
	assertDetectionRuleCount(t, store, "asset.role_mismatch", 1)

	service := makeEvent(17, "192.168.50.1", 443, 200)
	service.Kind = contracts.EventServiceObservation
	service.Service = &contracts.Service{Port: 8443, Protocol: "tcp", Name: "https", Product: "Example", Version: "1.0", Confidence: 90}
	if _, err := store.Ingest(ctx, service); err != nil {
		t.Fatal(err)
	}
	service.EventID, service.IdempotencyKey = "evt-v12-intel-018", "idem-v12-intel-018"
	service.ObservedAt = base.Add(18 * time.Minute)
	service.Service = &contracts.Service{Port: 8443, Protocol: "tcp", Name: "https", Product: "Example", Version: "2.0", Confidence: 90}
	if _, err := store.Ingest(ctx, service); err != nil {
		t.Fatal(err)
	}
	assertDetectionRuleCount(t, store, "service.version_changed", 1)
}

func assertDetectionRuleCount(t *testing.T, store *Store, ruleID string, minimum int) {
	t.Helper()
	var count int
	if err := store.Pool().QueryRow(t.Context(), `SELECT count(*) FROM detections WHERE rule_id=$1`, ruleID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count < minimum {
		t.Fatalf("rule %s produced %d detections; expected at least %d", ruleID, count, minimum)
	}
}
