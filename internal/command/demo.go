package command

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/isaiahneal/overcast/internal/config"
	"github.com/isaiahneal/overcast/internal/events"
	"github.com/isaiahneal/overcast/internal/storage/postgres"
	"github.com/isaiahneal/overcast/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

const demoSensorID = "sensor-overcast-demo"

func loadDemo(ctx context.Context, cfg config.Config, progressive bool) (int, error) {
	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	store.ConfigureDetections(cfg.Detections.Rules)
	if err := store.ConfigureGeoIP(cfg.Enrichment.GeoIP.DatabasePath, cfg.Enrichment.GeoIP.Source); err != nil {
		return 0, err
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		return 0, err
	}
	loaded := 0
	for _, event := range demoEvents(time.Now().UTC()) {
		if err := events.Validate(event, time.Now().UTC()); err != nil {
			return loaded, fmt.Errorf("invalid bundled demo event %s: %w", event.EventID, err)
		}
		result, err := store.Ingest(ctx, event)
		if err != nil {
			return loaded, err
		}
		if !result.Duplicate {
			loaded++
		}
		if progressive {
			select {
			case <-ctx.Done():
				return loaded, ctx.Err()
			case <-time.After(180 * time.Millisecond):
			}
		}
	}
	return loaded, nil
}

func resetDemo(ctx context.Context, cfg config.Config) error {
	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer store.Close()
	tx, err := store.Pool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	statements := []string{
		`CREATE TEMP TABLE demo_asset_ids ON COMMIT DROP AS SELECT DISTINCT asset_id AS id FROM observations WHERE sensor_id=$1 AND asset_id IS NOT NULL`,
		`DELETE FROM alert_state_transitions WHERE alert_id IN (SELECT a.id FROM alerts a JOIN detections d ON d.id=a.detection_id WHERE d.asset_id IN (SELECT id FROM demo_asset_ids) OR d.dedup_key='sensor.packet_drops:'||$1)`,
		`DELETE FROM alerts WHERE detection_id IN (SELECT id FROM detections WHERE asset_id IN (SELECT id FROM demo_asset_ids) OR dedup_key='sensor.packet_drops:'||$1)`,
		`DELETE FROM detections WHERE asset_id IN (SELECT id FROM demo_asset_ids) OR dedup_key='sensor.packet_drops:'||$1`,
		`DELETE FROM scan_runs WHERE sensor_id=$1`,
		`DELETE FROM observations WHERE sensor_id=$1`,
		`DELETE FROM flows WHERE sensor_id=$1`,
		`DELETE FROM assets WHERE id IN (SELECT id FROM demo_asset_ids)`,
		`DELETE FROM sensors WHERE id=$1`,
	}
	for _, statement := range statements {
		arguments := []any{}
		if strings.Contains(statement, "$1") {
			arguments = append(arguments, demoSensorID)
		}
		if _, err := tx.Exec(ctx, statement, arguments...); err != nil {
			return fmt.Errorf("reset demo data: %w", err)
		}
	}
	return tx.Commit(ctx)
}

func demoEvents(now time.Time) []contracts.Event {
	base := now.Add(-42 * time.Minute).Truncate(time.Second)
	type device struct {
		id, mac, ip, hostname, destination, deviceType, vendor string
		port                                                   uint16
		bytes                                                  uint64
	}
	devices := []device{
		{"gateway", "02:00:00:00:00:01", "192.168.50.1", "northstar-gateway.local", "1.1.1.1", "gateway", "Ubiquiti", 53, 8420},
		{"laptop", "02:00:00:00:00:10", "192.168.50.10", "isaiah-mbp.local", "104.18.32.47", "laptop", "Apple", 443, 284000},
		{"phone", "06:00:00:00:00:21", "192.168.50.21", "phone.local", "17.253.144.10", "phone", "Apple", 443, 99000},
		{"iot", "02:00:00:00:00:31", "192.168.50.31", "living-room-light.local", "192.168.50.1", "light", "Philips Hue", 53, 1400},
		{"server", "02:00:00:00:00:40", "192.168.50.40", "studio-server.local", "151.101.1.69", "server", "Synology", 443, 810000},
		{"new-device", "06:00:00:00:00:55", "192.168.50.55", "unknown-55.local", "192.168.50.1", "unknown", "", 53, 860},
	}
	eventList := make([]contracts.Event, 0, 10)
	for index, device := range devices {
		observedAt := base.Add(time.Duration(index) * 4 * time.Minute)
		eventList = append(eventList, contracts.Event{SchemaVersion: 1, EventID: "demo-" + device.id, IdempotencyKey: "demo:" + device.id, SensorID: demoSensorID, Kind: contracts.EventNetworkObservation, ObservedAt: observedAt, Interface: "fixture0", IPVersion: 4, Transport: map[bool]string{true: "udp", false: "tcp"}[device.port == 53], Source: contracts.Endpoint{MAC: device.mac, IP: device.ip, Hostname: device.hostname, Port: 51000 + uint16(index)}, Destination: contracts.Endpoint{IP: device.destination, Port: device.port}, Packets: 12 + uint64(index), Bytes: device.bytes, Direction: map[bool]string{true: "east-west", false: "outbound"}[device.destination == "192.168.50.1"], Observation: "demo-fixture", Metadata: map[string]any{"device_type": device.deviceType, "vendor": device.vendor}, Evidence: demoEvidence("evidence-"+device.id, "Deterministic Overcast demo observation")})
	}
	eventList = append(eventList,
		contracts.Event{SchemaVersion: 1, EventID: "demo-server-ssh", IdempotencyKey: "demo:server:ssh", SensorID: demoSensorID, Kind: contracts.EventServiceObservation, ObservedAt: base.Add(30 * time.Minute), Interface: "fixture0", IPVersion: 4, Transport: "tcp", Source: contracts.Endpoint{MAC: "02:00:00:00:00:40", IP: "192.168.50.40", Hostname: "studio-server.local"}, Observation: "nmap-fixture", Service: &contracts.Service{Port: 22, Protocol: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.9", Confidence: 96}, Evidence: demoEvidence("evidence-server-ssh", "Routine enrichment found an SSH service")},
		contracts.Event{SchemaVersion: 1, EventID: "demo-iot-http", IdempotencyKey: "demo:iot:http", SensorID: demoSensorID, Kind: contracts.EventServiceObservation, ObservedAt: base.Add(31 * time.Minute), Interface: "fixture0", IPVersion: 4, Transport: "tcp", Source: contracts.Endpoint{MAC: "02:00:00:00:00:31", IP: "192.168.50.31", Hostname: "living-room-light.local"}, Observation: "nmap-fixture", Service: &contracts.Service{Port: 80, Protocol: "tcp", Name: "http", Product: "embedded-http", Version: "1.4", Confidence: 84}, Evidence: demoEvidence("evidence-iot-http", "Routine enrichment found a local HTTP service")},
		contracts.Event{SchemaVersion: 1, EventID: "demo-dns-failure", IdempotencyKey: "demo:dns:failure", SensorID: demoSensorID, Kind: contracts.EventNetworkObservation, ObservedAt: base.Add(34 * time.Minute), Interface: "fixture0", IPVersion: 4, Transport: "udp", Source: contracts.Endpoint{MAC: "02:00:00:00:00:10", IP: "192.168.50.10", Port: 55123}, Destination: contracts.Endpoint{IP: "192.168.50.1", Port: 53}, Packets: 38, Bytes: 4200, Direction: "east-west", Observation: "demo-fixture", Metadata: map[string]any{"dns_response_code": "NXDOMAIN", "dns_failure_count": 38}, Evidence: demoEvidence("evidence-dns-failure", "Fixture models a bounded DNS failure spike")},
		contracts.Event{SchemaVersion: 1, EventID: "demo-sensor-drops", IdempotencyKey: "demo:sensor:drops", SensorID: demoSensorID, Kind: contracts.EventSensorHealth, ObservedAt: base.Add(38 * time.Minute), Observation: "demo-fixture", Health: &contracts.SensorHealth{CaptureState: "degraded", PacketRate: 1842.4, PacketDrops: 187, SpoolBytes: 28416, ClockDriftMS: 18}, Evidence: demoEvidence("evidence-sensor-drops", "Fixture sensor reported packet drops")},
	)
	return eventList
}

func demoEvidence(id, summary string) []contracts.Evidence {
	return []contracts.Evidence{{ID: id, Source: "demo-fixture", Summary: summary, Confidence: 1}}
}
