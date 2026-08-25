package postgres

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
)

type investigationRowFixture struct{}

func (investigationRowFixture) Scan(destinations ...any) error {
	now := time.Date(2026, time.August, 25, 12, 0, 0, 0, time.UTC)
	*(destinations[0].(*string)) = "investigation-fixture"
	*(destinations[1].(*string)) = "Fixture"
	*(destinations[2].(*string)) = "open"
	*(destinations[3].(*int)) = 42
	*(destinations[4].(*float64)) = 0.8
	*(destinations[5].(*string)) = "asset-fixture"
	*(destinations[6].(*string)) = "Fixture asset"
	*(destinations[7].(*string)) = "example.test"
	*(destinations[8].(*time.Time)) = now
	*(destinations[9].(*time.Time)) = now
	*(destinations[10].(*int)) = 1
	*(destinations[11].(*string)) = "fixture"
	*(destinations[12].(*string)) = "Fixture summary"
	*(destinations[13].(*[]byte)) = []byte("null")
	*(destinations[14].(*bool)) = false
	*(destinations[15].(*int)) = 0
	*(destinations[16].(*[]byte)) = []byte("null")
	return nil
}

func TestScanInvestigationInitializesRequiredCollections(t *testing.T) {
	item, err := scanInvestigation(investigationRowFixture{})
	if err != nil {
		t.Fatal(err)
	}
	if item.SupportingEvidence == nil || item.ScoreBreakdown == nil || item.RecommendedActions == nil {
		t.Fatalf("required collections contain nil: %#v", item)
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"supporting_evidence":[]`)) {
		t.Fatalf("investigation JSON violates array contract: %s", encoded)
	}
}

func TestFlowEndpointMarksOnlyMatchingLocalSensorAddressAsThisDevice(t *testing.T) {
	store := &Store{
		localSensorID: "sensor-local",
		localAddresses: map[string]struct{}{
			"192.168.1.152": {},
			"2600:4040:2a07:1e00:408e:d9ae:4c7a:cc86": {},
		},
	}
	endpoint := store.flowEndpoint("sensor-local", "192.168.1.152", 443, endpointIdentity{}, nil)
	if !endpoint.ThisDevice || endpoint.DeviceType != "computer" || !endpoint.Local {
		t.Fatalf("local endpoint=%#v", endpoint)
	}
	remoteSensor := store.flowEndpoint("sensor-remote", "192.168.1.152", 443, endpointIdentity{}, nil)
	if remoteSensor.ThisDevice {
		t.Fatalf("remote sensor endpoint incorrectly marked this device: %#v", remoteSensor)
	}
	publicAddress := "2600:4040:2a07:1e00:408e:d9ae:4c7a:cc86"
	publicEndpoint := store.flowEndpoint("sensor-local", publicAddress, 443, endpointIdentity{}, nil)
	if !publicEndpoint.ThisDevice || !publicEndpoint.Local || publicEndpoint.DeviceType != "computer" {
		t.Fatalf("local public endpoint=%#v", publicEndpoint)
	}
	remotePublic := store.flowEndpoint("sensor-remote", publicAddress, 443, endpointIdentity{}, nil)
	if remotePublic.ThisDevice || remotePublic.Local || remotePublic.DeviceType != "external" {
		t.Fatalf("remote public endpoint incorrectly treated as local: %#v", remotePublic)
	}
}

func TestFlowEndpointUsesObservedDomainForExternalAddress(t *testing.T) {
	store := &Store{}
	endpoint := store.flowEndpoint("sensor", "203.0.113.20", 443, endpointIdentity{}, []string{"updates.example.test"})
	if endpoint.Name != "updates.example.test" || len(endpoint.Domains) != 1 || endpoint.Local {
		t.Fatalf("endpoint=%#v", endpoint)
	}
}

func TestConfigureThreatIntelligenceNormalizesCountryCodes(t *testing.T) {
	store := &Store{}
	store.ConfigureThreatIntelligence(config.ThreatIntelligence{WatchedCountryCodes: []string{"cn", " RU "}})
	if !store.countryWatched("CN") || !store.countryWatched("ru") || store.countryWatched("US") {
		t.Fatalf("watched countries=%#v", store.watchedCountries)
	}
}
