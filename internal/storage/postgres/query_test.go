package postgres

import (
	"testing"

	"github.com/isaiahneal/overwatch/internal/config"
)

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
