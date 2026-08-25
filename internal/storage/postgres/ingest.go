package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

func (s *Store) Ingest(ctx context.Context, event contracts.Event) (storage.IngestResult, error) {
	if rawAdvertisingIdentifierPresent(event.Metadata) {
		return storage.IngestResult{}, errors.New("raw advertising identifiers are forbidden at the storage boundary")
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return storage.IngestResult{}, fmt.Errorf("begin ingestion: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `INSERT INTO sensors(id,name,last_heartbeat,updated_at) VALUES($1,$1,$2,now()) ON CONFLICT(id) DO UPDATE SET last_heartbeat=GREATEST(sensors.last_heartbeat, EXCLUDED.last_heartbeat),updated_at=now()`, event.SensorID, event.ObservedAt); err != nil {
		return storage.IngestResult{}, fmt.Errorf("ensure sensor: %w", err)
	}
	evidence, err := json.Marshal(event.Evidence)
	if err != nil {
		return storage.IngestResult{}, fmt.Errorf("encode evidence: %w", err)
	}
	metadataValue := event.Metadata
	if metadataValue == nil {
		metadataValue = map[string]any{}
	}
	metadata, err := json.Marshal(metadataValue)
	if err != nil {
		return storage.IngestResult{}, fmt.Errorf("encode metadata: %w", err)
	}
	command, err := tx.Exec(ctx, `
		INSERT INTO observations(event_id,idempotency_key,schema_version,sensor_id,kind,observed_at,interface_name,vlan,ip_version,transport,source_mac,destination_mac,source_ip,destination_ip,source_port,destination_port,packets,bytes,direction,observation_source,evidence,metadata)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
		ON CONFLICT DO NOTHING`, event.EventID, event.IdempotencyKey, event.SchemaVersion, event.SensorID, event.Kind, event.ObservedAt, event.Interface, event.VLAN, event.IPVersion, strings.ToLower(event.Transport), nullString(event.Source.MAC), nullString(event.Destination.MAC), nullString(event.Source.IP), nullString(event.Destination.IP), event.Source.Port, event.Destination.Port, event.Packets, event.Bytes, valueOr(event.Direction, "unknown"), event.Observation, evidence, metadata)
	if err != nil {
		return storage.IngestResult{}, fmt.Errorf("insert observation: %w", err)
	}
	if command.RowsAffected() == 0 {
		if err := tx.Commit(ctx); err != nil {
			return storage.IngestResult{}, fmt.Errorf("commit duplicate ingestion: %w", err)
		}
		return storage.IngestResult{Duplicate: true}, nil
	}
	if err := ingestDomainEvidence(ctx, tx, event); err != nil {
		return storage.IngestResult{}, err
	}

	if event.Kind == contracts.EventSensorHealth {
		if err := s.ingestHealth(ctx, tx, event); err != nil {
			return storage.IngestResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return storage.IngestResult{}, fmt.Errorf("commit sensor health: %w", err)
		}
		return storage.IngestResult{}, nil
	}
	if event.Kind == contracts.EventHostObservation {
		result := storage.IngestResult{}
		result.AlertID, err = s.ingestHostIntelligence(ctx, tx, event)
		if err != nil {
			return storage.IngestResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return storage.IngestResult{}, fmt.Errorf("commit host observation: %w", err)
		}
		return result, nil
	}
	if !sourceRepresentsAsset(event) {
		result := storage.IngestResult{}
		if event.Source.IP != "" && event.Destination.IP != "" && event.Transport != "" {
			result.FlowID, err = upsertFlow(ctx, tx, event)
			if err != nil {
				return storage.IngestResult{}, err
			}
		}
		result.AlertID, err = s.ingestNetworkIntelligence(ctx, tx, event, "", result.FlowID)
		if err != nil {
			return storage.IngestResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return storage.IngestResult{}, fmt.Errorf("commit external observation: %w", err)
		}
		return result, nil
	}

	assetID, created, conflictAssetID, err := resolveAsset(ctx, tx, event)
	if err != nil {
		return storage.IngestResult{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE observations SET asset_id=$2 WHERE event_id=$1`, event.EventID, assetID); err != nil {
		return storage.IngestResult{}, fmt.Errorf("attribute observation: %w", err)
	}

	result := storage.IngestResult{AssetID: assetID}
	if event.Source.IP != "" && event.Destination.IP != "" && event.Transport != "" {
		result.FlowID, err = upsertFlow(ctx, tx, event)
		if err != nil {
			return storage.IngestResult{}, err
		}
	}
	if created && s.detectionEnabled("asset.new") {
		result.AlertID, err = upsertDetection(ctx, tx, "asset.new", "New asset observed", "informational", 0.95, assetID, "A source with a previously unseen strong identity was observed.", "Confirm the device owner, expected network location, and services.", event.Evidence, "asset.new:"+assetID, event.ObservedAt)
		if err != nil {
			return storage.IngestResult{}, err
		}
	}
	if conflictAssetID != "" && s.detectionEnabled("identity.ip_conflict") {
		result.AlertID, err = upsertDetection(ctx, tx, "identity.ip_conflict", "IP address conflict", "high", 0.92, assetID, fmt.Sprintf("The address %s is currently attributed to both %s and %s using conflicting strong identity evidence.", event.Source.IP, assetID, conflictAssetID), "Check DHCP leases, duplicate static addressing, and MAC evidence before merging assets.", event.Evidence, "identity.ip_conflict:"+event.SensorID+":"+event.Source.IP, event.ObservedAt)
		if err != nil {
			return storage.IngestResult{}, err
		}
	}
	if event.Service != nil {
		isNew, err := upsertService(ctx, tx, assetID, event)
		if err != nil {
			return storage.IngestResult{}, err
		}
		if isNew && s.detectionEnabled("service.new") {
			result.AlertID, err = upsertDetection(ctx, tx, "service.new", "New listening service", "low", 0.9, assetID, fmt.Sprintf("A previously unseen %s service was observed on %s/%d.", event.Service.Name, event.Service.Protocol, event.Service.Port), "Confirm the service is expected and compare its fingerprint with the asset baseline.", event.Evidence, fmt.Sprintf("service.new:%s:%s:%d", assetID, event.Service.Protocol, event.Service.Port), event.ObservedAt)
			if err != nil {
				return storage.IngestResult{}, err
			}
		}
	}
	intelligenceAlertID, err := s.ingestNetworkIntelligence(ctx, tx, event, assetID, result.FlowID)
	if err != nil {
		return storage.IngestResult{}, err
	}
	if intelligenceAlertID != "" {
		result.AlertID = intelligenceAlertID
	}
	privacyAlertID, err := s.ingestAdvertisingIdentifiers(ctx, tx, event, assetID, result.FlowID)
	if err != nil {
		return storage.IngestResult{}, err
	}
	if privacyAlertID != "" {
		result.AlertID = privacyAlertID
	}
	if err := tx.Commit(ctx); err != nil {
		return storage.IngestResult{}, fmt.Errorf("commit ingestion: %w", err)
	}
	return result, nil
}

func rawAdvertisingIdentifierPresent(metadata map[string]any) bool {
	for _, key := range []string{"advertising_id", "idfa", "gaid", "aaid"} {
		if value, exists := metadata[key]; exists && strings.TrimSpace(fmt.Sprint(value)) != "" {
			return true
		}
	}
	return false
}

func resolveAsset(ctx context.Context, tx pgx.Tx, event contracts.Event) (assetID string, created bool, conflictAssetID string, err error) {
	normalizedMAC := strings.ToLower(event.Source.MAC)
	deviceType, vendor := classifyDevice(event)
	if normalizedMAC != "" {
		err = tx.QueryRow(ctx, `SELECT asset_id FROM mac_addresses WHERE sensor_id=$1 AND address=$2`, event.SensorID, normalizedMAC).Scan(&assetID)
		if err != nil && err != pgx.ErrNoRows {
			return "", false, "", fmt.Errorf("resolve MAC identity: %w", err)
		}
	}
	// Address-only evidence can attribute a new observation to the one current
	// asset at that address, but it never merges two asset records.
	if assetID == "" && event.Source.IP != "" {
		err = tx.QueryRow(ctx, `SELECT asset_id FROM ip_address_observations WHERE sensor_id=$1 AND address=$2 AND current ORDER BY last_seen DESC LIMIT 1`, event.SensorID, event.Source.IP).Scan(&assetID)
		if err != nil && err != pgx.ErrNoRows {
			return "", false, "", fmt.Errorf("resolve current IP attribution: %w", err)
		}
	}
	if assetID == "" {
		assetID = ids.New()
		created = true
		displayName := firstNonEmpty(event.Source.Hostname, event.Source.IP, normalizedMAC, "Unknown asset")
		confidence := 0.55
		reason := "Temporary address evidence; no permanent merge was made."
		if normalizedMAC != "" {
			confidence = 0.95
			reason = "Stable link-layer address observed directly by the sensor."
		}
		if _, err := tx.Exec(ctx, `INSERT INTO assets(id,display_name,device_type,vendor,identity_confidence,confidence_reason,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,$7,$7)`, assetID, displayName, deviceType, nullString(vendor), confidence, reason, event.ObservedAt); err != nil {
			return "", false, "", fmt.Errorf("create asset: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE assets SET last_seen=GREATEST(last_seen,$2),device_type=CASE WHEN device_type='unknown' AND $3<>'unknown' THEN $3 ELSE device_type END,vendor=COALESCE(vendor,NULLIF($4,'')),version=version+1 WHERE id=$1`, assetID, event.ObservedAt, deviceType, vendor); err != nil {
		return "", false, "", fmt.Errorf("touch asset: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO asset_interfaces(id,asset_id,sensor_id,interface_name,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$5) ON CONFLICT(asset_id,sensor_id,interface_name) DO UPDATE SET last_seen=GREATEST(asset_interfaces.last_seen,EXCLUDED.last_seen)`, ids.New(), assetID, event.SensorID, event.Interface, event.ObservedAt); err != nil {
		return "", false, "", fmt.Errorf("upsert asset interface: %w", err)
	}
	if normalizedMAC != "" {
		randomized := false
		if parsed, parseErr := net.ParseMAC(normalizedMAC); parseErr == nil && len(parsed) > 0 {
			randomized = parsed[0]&2 != 0
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mac_addresses(id,asset_id,sensor_id,address,randomized,first_seen,last_seen,confidence) VALUES($1,$2,$3,$4,$5,$6,$6,0.95) ON CONFLICT(sensor_id,address) DO UPDATE SET last_seen=GREATEST(mac_addresses.last_seen,EXCLUDED.last_seen)`, ids.New(), assetID, event.SensorID, normalizedMAC, randomized, event.ObservedAt); err != nil {
			return "", false, "", fmt.Errorf("upsert MAC: %w", err)
		}
	}
	if event.Source.IP != "" {
		queryErr := tx.QueryRow(ctx, `SELECT asset_id FROM ip_address_observations WHERE sensor_id=$1 AND address=$2 AND current AND asset_id<>$3 ORDER BY last_seen DESC LIMIT 1`, event.SensorID, event.Source.IP, assetID).Scan(&conflictAssetID)
		if queryErr != nil && queryErr != pgx.ErrNoRows {
			return "", false, "", fmt.Errorf("check IP conflict: %w", queryErr)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ip_address_observations(id,asset_id,sensor_id,address,first_seen,last_seen,confidence) VALUES($1,$2,$3,$4,$5,$5,$6) ON CONFLICT(asset_id,sensor_id,address) DO UPDATE SET last_seen=GREATEST(ip_address_observations.last_seen,EXCLUDED.last_seen),current=true`, ids.New(), assetID, event.SensorID, event.Source.IP, event.ObservedAt, confidenceForMAC(normalizedMAC)); err != nil {
			return "", false, "", fmt.Errorf("upsert IP: %w", err)
		}
	}
	if event.Source.Hostname != "" {
		hostname := strings.TrimSuffix(strings.ToLower(event.Source.Hostname), ".")
		if len(hostname) <= 253 {
			if _, err := tx.Exec(ctx, `INSERT INTO hostnames(id,asset_id,name,source,first_seen,last_seen,confidence) VALUES($1,$2,$3,$4,$5,$5,0.75) ON CONFLICT(asset_id,name,source) DO UPDATE SET last_seen=GREATEST(hostnames.last_seen,EXCLUDED.last_seen)`, ids.New(), assetID, hostname, valueOr(event.Observation, "unknown"), event.ObservedAt); err != nil {
				return "", false, "", fmt.Errorf("upsert hostname: %w", err)
			}
		}
	}
	return assetID, created, conflictAssetID, nil
}

func sourceRepresentsAsset(event contracts.Event) bool {
	if event.Source.IP == "" {
		return event.Source.MAC != "" || event.Source.Hostname != ""
	}
	address := net.ParseIP(event.Source.IP)
	if address == nil {
		return false
	}
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || event.Direction == "outbound" || event.Direction == "east-west"
}

func (s *Store) Quarantine(ctx context.Context, sensorID, eventID, reason string, raw []byte) error {
	if len(raw) > 1<<20 {
		raw = raw[:1<<20]
	}
	var document any
	if len(raw) > 0 && json.Valid(raw) {
		document = json.RawMessage(raw)
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO ingestion_failures(id,sensor_id,event_id,reason,raw_event) VALUES($1,$2,$3,$4,$5)`, ids.New(), nullString(sensorID), nullString(eventID), reason, document)
	if err != nil {
		return fmt.Errorf("quarantine event: %w", err)
	}
	return nil
}

func upsertFlow(ctx context.Context, tx pgx.Tx, event contracts.Event) (string, error) {
	type endpoint struct {
		ip   string
		port uint16
	}
	a := endpoint{event.Source.IP, event.Source.Port}
	b := endpoint{event.Destination.IP, event.Destination.Port}
	forward := true
	if b.ip < a.ip || (b.ip == a.ip && b.port < a.port) {
		a, b = b, a
		forward = false
	}
	addressFamily := 4
	if strings.Contains(a.ip, ":") || strings.Contains(b.ip, ":") {
		addressFamily = 6
	}
	flowKey := fmt.Sprintf("%s|%d|%s|%s:%d|%s:%d|%d", event.SensorID, addressFamily, strings.ToLower(event.Transport), a.ip, a.port, b.ip, b.port, event.VLAN)
	flowID := ids.New()
	initiatorIP, initiatorPort := event.Source.IP, event.Source.Port
	initiatorInferred := false
	if value := metadataString(event.Metadata, "flow_initiator_ip"); value != "" {
		initiatorIP = value
		initiatorPort = metadataUint16(event.Metadata, "flow_initiator_port", event.Source.Port)
		initiatorInferred = metadataBool(event.Metadata, "flow_initiator_inferred")
	}
	responderIP, responderPort := event.Destination.IP, event.Destination.Port
	if initiatorIP != event.Source.IP || initiatorPort != event.Source.Port {
		responderIP, responderPort = event.Source.IP, event.Source.Port
	}
	packetsForward, packetsReverse, bytesForward, bytesReverse := uint64(0), uint64(0), uint64(0), uint64(0)
	if forward {
		packetsForward, bytesForward = event.Packets, event.Bytes
	} else {
		packetsReverse, bytesReverse = event.Packets, event.Bytes
	}
	err := tx.QueryRow(ctx, `INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,vlan,direction,packets_forward,packets_reverse,bytes_forward,bytes_reverse,first_seen,last_seen,tcp_flags,initiator_ip,initiator_port,responder_ip,responder_port,initiator_inferred)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$16,$17,$18,$19,$20,$21,$22)
		ON CONFLICT(flow_key) DO UPDATE SET packets_forward=flows.packets_forward+EXCLUDED.packets_forward,packets_reverse=flows.packets_reverse+EXCLUDED.packets_reverse,bytes_forward=flows.bytes_forward+EXCLUDED.bytes_forward,bytes_reverse=flows.bytes_reverse+EXCLUDED.bytes_reverse,last_seen=GREATEST(flows.last_seen,EXCLUDED.last_seen),tcp_flags=flows.tcp_flags|EXCLUDED.tcp_flags,initiator_ip=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.initiator_ip ELSE flows.initiator_ip END,initiator_port=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.initiator_port ELSE flows.initiator_port END,responder_ip=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.responder_ip ELSE flows.responder_ip END,responder_port=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.responder_port ELSE flows.responder_port END,initiator_inferred=flows.initiator_inferred AND EXCLUDED.initiator_inferred
		RETURNING id`, flowID, flowKey, event.SensorID, addressFamily, strings.ToLower(event.Transport), a.ip, a.port, b.ip, b.port, event.VLAN, valueOr(event.Direction, "unknown"), packetsForward, packetsReverse, bytesForward, bytesReverse, event.ObservedAt, event.TCPFlags, initiatorIP, initiatorPort, responderIP, responderPort, initiatorInferred).Scan(&flowID)
	if err != nil {
		return "", fmt.Errorf("upsert flow: %w", err)
	}
	return flowID, nil
}

func upsertService(ctx context.Context, tx pgx.Tx, assetID string, event contracts.Event) (bool, error) {
	serviceID := ids.New()
	created := false
	err := tx.QueryRow(ctx, `INSERT INTO services(id,asset_id,protocol,port,name,product,version,extra_info,confidence,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)
		ON CONFLICT(asset_id,protocol,port) DO UPDATE SET name=EXCLUDED.name,product=EXCLUDED.product,version=EXCLUDED.version,extra_info=EXCLUDED.extra_info,confidence=EXCLUDED.confidence,last_seen=GREATEST(services.last_seen,EXCLUDED.last_seen),active=true
		RETURNING id,(xmax=0)`, serviceID, assetID, strings.ToLower(event.Service.Protocol), event.Service.Port, event.Service.Name, event.Service.Product, event.Service.Version, event.Service.ExtraInfo, event.Service.Confidence, event.ObservedAt).Scan(&serviceID, &created)
	if err != nil {
		return false, fmt.Errorf("upsert service: %w", err)
	}
	fingerprint, _ := json.Marshal(event.Service)
	if _, err := tx.Exec(ctx, `INSERT INTO service_observations(id,service_id,event_id,observed_at,fingerprint) VALUES($1,$2,$3,$4,$5)`, ids.New(), serviceID, event.EventID, event.ObservedAt, fingerprint); err != nil {
		return false, fmt.Errorf("insert service observation: %w", err)
	}
	return created, nil
}

func upsertDetection(ctx context.Context, tx pgx.Tx, ruleID, title, severity string, confidence float64, assetID, why, recommendation string, evidence []contracts.Evidence, dedupKey string, occurredAt time.Time) (string, error) {
	return upsertDetectionWithMetadata(ctx, tx, ruleID, title, severity, confidence, assetID, why, recommendation, evidence, nil, dedupKey, occurredAt)
}

func upsertDetectionWithMetadata(ctx context.Context, tx pgx.Tx, ruleID, title, severity string, confidence float64, assetID, why, recommendation string, evidence []contracts.Evidence, metadata map[string]any, dedupKey string, occurredAt time.Time) (string, error) {
	detectionID, alertID := ids.New(), ids.New()
	evidenceJSON, _ := json.Marshal(evidence)
	metadataJSON, _ := json.Marshal(metadata)
	if metadata == nil {
		metadataJSON = []byte("{}")
	}
	err := tx.QueryRow(ctx, `INSERT INTO detections(id,rule_id,asset_id,title,severity,confidence,why,recommendation,evidence,metadata,dedup_key,first_occurrence,last_occurrence)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)
		ON CONFLICT(dedup_key) DO UPDATE SET last_occurrence=GREATEST(detections.last_occurrence,EXCLUDED.last_occurrence),occurrence_count=detections.occurrence_count+1,evidence=EXCLUDED.evidence,metadata=EXCLUDED.metadata,why=EXCLUDED.why,recommendation=EXCLUDED.recommendation,confidence=EXCLUDED.confidence
		RETURNING id`, detectionID, ruleID, nullString(assetID), title, severity, confidence, why, recommendation, evidenceJSON, metadataJSON, dedupKey, occurredAt).Scan(&detectionID)
	if err != nil {
		return "", fmt.Errorf("upsert detection: %w", err)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO alerts(id,detection_id) VALUES($1,$2) ON CONFLICT(detection_id) DO UPDATE SET updated_at=now() RETURNING id`, alertID, detectionID).Scan(&alertID); err != nil {
		return "", fmt.Errorf("upsert alert: %w", err)
	}
	return alertID, nil
}

func (s *Store) ingestHealth(ctx context.Context, tx pgx.Tx, event contracts.Event) error {
	health := event.Health
	if _, err := tx.Exec(ctx, `UPDATE sensors SET capture_state=$2,packet_rate=$3,packet_drops=$4,spool_bytes=$5,clock_drift_ms=$6,last_heartbeat=$7,updated_at=now() WHERE id=$1`, event.SensorID, health.CaptureState, health.PacketRate, health.PacketDrops, health.SpoolBytes, health.ClockDriftMS, event.ObservedAt); err != nil {
		return fmt.Errorf("update sensor health: %w", err)
	}
	if health.PacketDrops > 100 && s.detectionEnabled("sensor.packet_drops") {
		if _, err := upsertDetection(ctx, tx, "sensor.packet_drops", "Sensor packet-drop degradation", "medium", 0.95, "", fmt.Sprintf("Sensor %s reported %d packet drops.", event.SensorID, health.PacketDrops), "Check interface load, capture buffers, sensor CPU, and spool pressure.", event.Evidence, "sensor.packet_drops:"+event.SensorID, event.ObservedAt); err != nil {
			return err
		}
	}
	return nil
}

func nullString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func confidenceForMAC(mac string) float64 {
	if mac != "" {
		return 0.95
	}
	return 0.55
}

func classifyDevice(event contracts.Event) (string, string) {
	deviceType := strings.ToLower(strings.TrimSpace(metadataString(event.Metadata, "device_type")))
	vendor := strings.TrimSpace(metadataString(event.Metadata, "vendor"))
	allowed := map[string]bool{"gateway": true, "laptop": true, "phone": true, "light": true, "server": true, "iot": true, "unknown": true}
	if !allowed[deviceType] {
		deviceType = ""
	}
	if deviceType == "" {
		hostname := strings.ToLower(event.Source.Hostname)
		switch {
		case strings.Contains(hostname, "gateway"), strings.Contains(hostname, "router"):
			deviceType = "gateway"
		case strings.Contains(hostname, "iphone"), strings.Contains(hostname, "android"), strings.Contains(hostname, "phone"):
			deviceType = "phone"
		case strings.Contains(hostname, "light"), strings.Contains(hostname, "bulb"):
			deviceType = "light"
		case strings.Contains(hostname, "server"), strings.Contains(hostname, "nas"):
			deviceType = "server"
		case strings.Contains(hostname, "laptop"), strings.Contains(hostname, "macbook"), strings.Contains(hostname, "mbp"):
			deviceType = "laptop"
		default:
			deviceType = "unknown"
		}
	}
	return deviceType, vendor
}

func metadataString(metadata map[string]any, key string) string {
	if value, ok := metadata[key].(string); ok {
		return value
	}
	return ""
}

func metadataUint16(metadata map[string]any, key string, fallback uint16) uint16 {
	switch value := metadata[key].(type) {
	case uint16:
		return value
	case int:
		if value >= 0 && value <= 65535 {
			return uint16(value)
		}
	case float64:
		if value >= 0 && value <= 65535 {
			return uint16(value)
		}
	}
	return fallback
}

func metadataBool(metadata map[string]any, key string) bool {
	value, _ := metadata[key].(bool)
	return value
}

func canonicalStrings(values []string) []string {
	copy := append([]string(nil), values...)
	sort.Strings(copy)
	return copy
}
