package postgres

import "testing"

func TestFlowEndpointMarksOnlyMatchingLocalSensorAddressAsThisDevice(t *testing.T) {
	store := &Store{
		localSensorID: "sensor-local",
		localAddresses: map[string]struct{}{
			"192.168.1.152": {},
			"2600:4040:2a07:1e00:408e:d9ae:4c7a:cc86": {},
		},
	}
	endpoint := store.flowEndpoint("sensor-local", "192.168.1.152", 443, endpointIdentity{})
	if !endpoint.ThisDevice || endpoint.DeviceType != "computer" || !endpoint.Local {
		t.Fatalf("local endpoint=%#v", endpoint)
	}
	remoteSensor := store.flowEndpoint("sensor-remote", "192.168.1.152", 443, endpointIdentity{})
	if remoteSensor.ThisDevice {
		t.Fatalf("remote sensor endpoint incorrectly marked this device: %#v", remoteSensor)
	}
	publicAddress := "2600:4040:2a07:1e00:408e:d9ae:4c7a:cc86"
	publicEndpoint := store.flowEndpoint("sensor-local", publicAddress, 443, endpointIdentity{})
	if !publicEndpoint.ThisDevice || !publicEndpoint.Local || publicEndpoint.DeviceType != "computer" {
		t.Fatalf("local public endpoint=%#v", publicEndpoint)
	}
	remotePublic := store.flowEndpoint("sensor-remote", publicAddress, 443, endpointIdentity{})
	if remotePublic.ThisDevice || remotePublic.Local || remotePublic.DeviceType != "external" {
		t.Fatalf("remote public endpoint incorrectly treated as local: %#v", remotePublic)
	}
}
