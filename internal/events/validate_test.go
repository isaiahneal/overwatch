package events

import (
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestValidate(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	valid := contracts.Event{
		SchemaVersion: 1, EventID: "evt-1", IdempotencyKey: "sensor:1", SensorID: "sensor-1",
		Kind: contracts.EventNetworkObservation, ObservedAt: now, Source: contracts.Endpoint{MAC: "02:00:00:00:00:01", IP: "192.168.1.2"},
		Evidence: []contracts.Evidence{{ID: "e-1", Source: "fixture", Confidence: 1}},
	}
	if err := Validate(valid, now); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
	invalid := valid
	invalid.Source.IP = "not-an-ip"
	invalid.Evidence = nil
	if err := Validate(invalid, now); err == nil {
		t.Fatal("invalid event accepted")
	}
}

func FuzzValidate(f *testing.F) {
	f.Add("192.168.1.1", "02:00:00:00:00:01")
	f.Fuzz(func(t *testing.T, ip, mac string) {
		event := contracts.Event{SchemaVersion: 1, EventID: "evt", IdempotencyKey: "idem", SensorID: "sensor", Kind: contracts.EventNetworkObservation, ObservedAt: time.Now(), Source: contracts.Endpoint{IP: ip, MAC: mac}, Evidence: []contracts.Evidence{{ID: "e", Source: "fuzz", Confidence: 1}}}
		_ = Validate(event, time.Now())
	})
}
