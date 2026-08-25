package events

import (
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestAdvertisingIdentifiersRequireOneWayHashes(t *testing.T) {
	base := contracts.Event{
		SchemaVersion: contracts.SchemaVersion, EventID: "evt-ad-id", IdempotencyKey: "ad-id:1", SensorID: "sensor",
		Kind: contracts.EventNetworkObservation, ObservedAt: time.Now().UTC(), Transport: "tcp",
		Source: contracts.Endpoint{IP: "192.168.1.10", Port: 51000}, Destination: contracts.Endpoint{IP: "203.0.113.20", Port: 443},
		Evidence: []contracts.Evidence{{ID: "evidence", Source: "test", Confidence: 1}},
	}
	raw := base
	raw.Metadata = map[string]any{"idfa": "00000000-0000-0000-0000-000000000000"}
	if err := Validate(raw, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "must not contain a raw advertising identifier") {
		t.Fatalf("raw advertising ID validation err=%v", err)
	}
	hashed := base
	hashed.Metadata = map[string]any{"advertising_id_hashes": []map[string]any{{"kind": "idfa", "hash": "sha256:" + strings.Repeat("a", 64), "domain": "app.appsflyer.com"}}}
	if err := Validate(hashed, time.Now().UTC()); err != nil {
		t.Fatalf("hashed advertising ID rejected: %v", err)
	}
}
