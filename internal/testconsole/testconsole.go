//go:build e2e

package testconsole

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const (
	testSchema   = "overwatch_e2e"
	testSensorID = "sensor-browser-test"
)

// Prepare resets and seeds a database schema reserved exclusively for browser
// tests. Refusing every other search path prevents test records from entering
// the operational schema.
func Prepare(ctx context.Context, cfg config.Config) error {
	databaseURL, err := url.Parse(cfg.Database.URL)
	if err != nil {
		return fmt.Errorf("parse browser-test database URL: %w", err)
	}
	query := databaseURL.Query()
	if query.Get("search_path") != testSchema {
		return fmt.Errorf("browser tests require the isolated %q search path", testSchema)
	}

	query.Del("search_path")
	databaseURL.RawQuery = query.Encode()
	adminDatabase := cfg.Database
	adminDatabase.URL = databaseURL.String()
	adminStore, err := postgres.Open(ctx, adminDatabase)
	if err != nil {
		return err
	}
	if _, err := adminStore.Pool().Exec(ctx, `DROP SCHEMA IF EXISTS overwatch_e2e CASCADE`); err != nil {
		adminStore.Close()
		return fmt.Errorf("reset browser-test schema: %w", err)
	}
	if _, err := adminStore.Pool().Exec(ctx, `CREATE SCHEMA overwatch_e2e`); err != nil {
		adminStore.Close()
		return fmt.Errorf("create browser-test schema: %w", err)
	}
	adminStore.Close()

	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer store.Close()
	store.ConfigureDetections(cfg.Detections.Rules)
	store.ConfigureThreatIntelligence(cfg.ThreatIntelligence)
	if err := store.ConfigureGeoIP(cfg.Enrichment.GeoIP.DatabasePath, cfg.Enrichment.GeoIP.Source); err != nil {
		return err
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		return err
	}
	for _, event := range eventsForBrowser(time.Now().UTC()) {
		if err := events.Validate(event, time.Now().UTC()); err != nil {
			return fmt.Errorf("invalid browser-test event %s: %w", event.EventID, err)
		}
		if _, err := store.Ingest(ctx, event); err != nil {
			return err
		}
	}
	return nil
}

func eventsForBrowser(now time.Time) []contracts.Event {
	base := now.Add(-42 * time.Minute).Truncate(time.Second)
	type device struct {
		id, mac, ip, hostname, destination, destinationDomain, deviceType, vendor string
		port                                                                      uint16
		bytes                                                                     uint64
	}
	devices := []device{
		{"gateway", "02:00:00:00:00:01", "192.168.50.1", "northstar-gateway.local", "1.1.1.1", "one.one.one.one", "gateway", "Ubiquiti", 53, 8420},
		{"laptop", "02:00:00:00:00:10", "192.168.50.10", "workstation-01.local", "104.18.32.47", "googleads.g.doubleclick.net", "laptop", "Apple", 443, 284000},
		{"phone", "06:00:00:00:00:21", "192.168.50.21", "phone.local", "17.253.144.10", "identity.ess.apple.com", "phone", "Apple", 443, 99000},
		{"iot", "02:00:00:00:00:31", "192.168.50.31", "living-room-light.local", "192.168.50.1", "northstar-gateway.local", "light", "Philips Hue", 53, 1400},
		{"server", "02:00:00:00:00:40", "192.168.50.40", "studio-server.local", "77.88.8.8", "mirror.yandex.ru", "server", "Synology", 443, 810000},
		{"new-device", "06:00:00:00:00:55", "192.168.50.55", "unknown-55.local", "192.168.50.1", "northstar-gateway.local", "unknown", "", 53, 860},
	}
	result := make([]contracts.Event, 0, 13)
	for index, device := range devices {
		observedAt := base.Add(time.Duration(index) * 4 * time.Minute)
		result = append(result, contracts.Event{SchemaVersion: 1, EventID: "browser-test-" + device.id, IdempotencyKey: "browser-test:" + device.id, SensorID: testSensorID, Kind: contracts.EventNetworkObservation, ObservedAt: observedAt, Interface: "fixture0", IPVersion: 4, Transport: map[bool]string{true: "udp", false: "tcp"}[device.port == 53], Source: contracts.Endpoint{MAC: device.mac, IP: device.ip, Hostname: device.hostname, Port: 51000 + uint16(index)}, Destination: contracts.Endpoint{IP: device.destination, Hostname: device.destinationDomain, Port: device.port}, Packets: 12 + uint64(index), Bytes: device.bytes, Direction: map[bool]string{true: "east-west", false: "outbound"}[device.destination == "192.168.50.1"], Observation: "browser-fixture", Metadata: map[string]any{"device_type": device.deviceType, "vendor": device.vendor}, Evidence: testEvidence("evidence-"+device.id, "Browser-test network observation")})
	}
	result = append(result,
		contracts.Event{SchemaVersion: 1, EventID: "browser-test-mdns", IdempotencyKey: "browser-test:mdns", SensorID: testSensorID, Kind: contracts.EventNetworkObservation, ObservedAt: base.Add(29 * time.Minute), Interface: "fixture0", IPVersion: 4, Transport: "udp", Source: contracts.Endpoint{MAC: "02:00:00:00:00:10", IP: "192.168.50.10", Hostname: "workstation-01.local", Port: 5353}, Destination: contracts.Endpoint{IP: "224.0.0.251", Port: 5353}, Packets: 4, Bytes: 960, Direction: "multicast", Observation: "browser-fixture", Evidence: testEvidence("evidence-mdns", "Browser-test multicast observation")},
		contracts.Event{SchemaVersion: 1, EventID: "browser-test-server-ssh", IdempotencyKey: "browser-test:server:ssh", SensorID: testSensorID, Kind: contracts.EventServiceObservation, ObservedAt: base.Add(30 * time.Minute), Interface: "fixture0", IPVersion: 4, Transport: "tcp", Source: contracts.Endpoint{MAC: "02:00:00:00:00:40", IP: "192.168.50.40", Hostname: "studio-server.local"}, Observation: "nmap-fixture", Service: &contracts.Service{Port: 22, Protocol: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.9", Confidence: 96}, Evidence: testEvidence("evidence-server-ssh", "Routine enrichment found an SSH service")},
		contracts.Event{SchemaVersion: 1, EventID: "browser-test-iot-http", IdempotencyKey: "browser-test:iot:http", SensorID: testSensorID, Kind: contracts.EventServiceObservation, ObservedAt: base.Add(31 * time.Minute), Interface: "fixture0", IPVersion: 4, Transport: "tcp", Source: contracts.Endpoint{MAC: "02:00:00:00:00:31", IP: "192.168.50.31", Hostname: "living-room-light.local"}, Observation: "nmap-fixture", Service: &contracts.Service{Port: 80, Protocol: "tcp", Name: "http", Product: "embedded-http", Version: "1.4", Confidence: 84}, Evidence: testEvidence("evidence-iot-http", "Routine enrichment found a local HTTP service")},
		contracts.Event{SchemaVersion: 1, EventID: "browser-test-dns-failure", IdempotencyKey: "browser-test:dns:failure", SensorID: testSensorID, Kind: contracts.EventNetworkObservation, ObservedAt: base.Add(34 * time.Minute), Interface: "fixture0", IPVersion: 4, Transport: "udp", Source: contracts.Endpoint{MAC: "02:00:00:00:00:10", IP: "192.168.50.10", Port: 55123}, Destination: contracts.Endpoint{IP: "192.168.50.1", Port: 53}, Packets: 38, Bytes: 4200, Direction: "east-west", Observation: "browser-fixture", Metadata: map[string]any{"dns_response_code": "NXDOMAIN", "dns_failure_count": 38}, Evidence: testEvidence("evidence-dns-failure", "Fixture models a bounded DNS failure spike")},
		contracts.Event{SchemaVersion: 1, EventID: "browser-test-sensor-drops", IdempotencyKey: "browser-test:sensor:drops", SensorID: testSensorID, Kind: contracts.EventSensorHealth, ObservedAt: base.Add(38 * time.Minute), Observation: "browser-fixture", Health: &contracts.SensorHealth{CaptureState: "degraded", PacketRate: 1842.4, PacketDrops: 187, SpoolBytes: 28416, ClockDriftMS: 18}, Evidence: testEvidence("evidence-sensor-drops", "Fixture sensor reported packet drops")},
		contracts.Event{SchemaVersion: 1, EventID: "browser-test-host-coverage", IdempotencyKey: "browser-test:host:coverage", SensorID: testSensorID, Kind: contracts.EventHostObservation, ObservedAt: base.Add(39 * time.Minute), Observation: "host-intelligence/v1", Host: &contracts.HostObservation{Type: "coverage", Subject: "partial", Indicators: []string{}, Coverage: []string{"process metadata", "persistence paths", "memory map inspection unavailable in browser tests"}, ProcessesSeen: 284, FilesSeen: 91}, Evidence: testEvidence("evidence-host-coverage", "Bounded browser-test host inspection completed")},
		contracts.Event{SchemaVersion: 1, EventID: "browser-test-host-privilege", IdempotencyKey: "browser-test:host:privilege", SensorID: testSensorID, Kind: contracts.EventHostObservation, ObservedAt: base.Add(40 * time.Minute), Observation: "host-intelligence/v1", Host: &contracts.HostObservation{Type: "process", Subject: "/private/tmp/.update/launchd", PID: 4812, ParentPID: 1, UID: 0, Username: "root", Executable: "/private/tmp/.update/launchd", Indicators: []string{"temporary-path-execution", "privileged-user-writable-exec", "hidden-executable", "system-binary-name-mismatch"}}, Evidence: testEvidence("evidence-host-privilege", "Fixture models a privileged hidden process")},
	)
	return result
}

func testEvidence(id, summary string) []contracts.Evidence {
	return []contracts.Evidence{{ID: id, Source: "browser-fixture", Summary: summary, Confidence: 1}}
}
