package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/communityid"
	eventvalidation "github.com/isaiahneal/overwatch/internal/events"
	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

func (s *Store) Ingest(ctx context.Context, event contracts.Event) (storage.IngestResult, error) {
	policyTime := s.currentTime()
	ctx = withPolicyTime(ctx, policyTime)
	if event.Metadata == nil {
		event.Metadata = map[string]any{}
	}
	canonicalEvent, err := canonicalizeEventMACs(event)
	if err != nil {
		return storage.IngestResult{}, err
	}
	event = canonicalEvent
	if err := eventvalidation.Validate(event, policyTime); err != nil {
		return storage.IngestResult{}, err
	}
	if rawAdvertisingIdentifierPresent(event.Metadata) {
		return storage.IngestResult{}, errors.New("raw advertising identifiers are forbidden at the storage boundary")
	}
	unenrichedEvent := event
	event, localEnrichment, err := s.applyLocalEnrichment(event)
	if err != nil {
		return storage.IngestResult{}, fmt.Errorf("apply local enrichment: %w", err)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return storage.IngestResult{}, fmt.Errorf("begin ingestion: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	localEnrichment.activationCurrent, err = lockLocalEnrichmentActivation(ctx, tx, localEnrichment.activationOrder, localEnrichment.datasetDigest)
	if err != nil {
		return storage.IngestResult{}, err
	}
	ctx = withLocalEnrichmentCurrent(ctx, localEnrichment.activationCurrent)
	if !localEnrichment.activationCurrent {
		metadata := make(map[string]any, len(unenrichedEvent.Metadata)+4)
		for key, value := range unenrichedEvent.Metadata {
			metadata[key] = value
		}
		unenrichedEvent.Metadata = metadata
		deriveInfrastructureMetadata(unenrichedEvent, metadata)
		event = unenrichedEvent
	}
	if firstNonEmpty(event.CommunityID, metadataString(event.Metadata, "community_id"), metadataString(event.Metadata, "community_flow_id")) == "" {
		event.CommunityID = communityid.FlowV1(event.Source.IP, event.Destination.IP, event.Source.Port, event.Destination.Port, event.Transport)
		if event.CommunityID != "" {
			event.Metadata["community_id"] = event.CommunityID
			event.Metadata["community_flow_id"] = event.CommunityID
		}
	}

	if _, err := tx.Exec(ctx, `INSERT INTO sensors(id,name,last_heartbeat,updated_at) VALUES($1,$1,$2,now()) ON CONFLICT(id) DO UPDATE SET last_heartbeat=GREATEST(sensors.last_heartbeat, EXCLUDED.last_heartbeat),updated_at=now()`, event.SensorID, event.ObservedAt); err != nil {
		return storage.IngestResult{}, fmt.Errorf("ensure sensor: %w", err)
	}
	var coverageMode contracts.CoverageMode
	if err := tx.QueryRow(ctx, `SELECT coverage_mode FROM sensors WHERE id=$1`, event.SensorID).Scan(&coverageMode); err != nil {
		return storage.IngestResult{}, fmt.Errorf("load sensor coverage: %w", err)
	}
	if !coverageMode.Valid() {
		coverageMode = contracts.CoverageUnknown
	}
	event.Metadata["sensor_coverage_mode"] = string(coverageMode)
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
	communityID := firstNonEmpty(event.CommunityID, metadataString(event.Metadata, "community_id"), metadataString(event.Metadata, "community_flow_id"))
	command, err := tx.Exec(ctx, `
		INSERT INTO observations(event_id,idempotency_key,schema_version,sensor_id,kind,observed_at,interface_name,vlan,ip_version,transport,source_mac,destination_mac,source_ip,destination_ip,source_port,destination_port,packets,bytes,direction,observation_source,evidence,metadata,community_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
		ON CONFLICT DO NOTHING`, event.EventID, event.IdempotencyKey, event.SchemaVersion, event.SensorID, event.Kind, event.ObservedAt, event.Interface, event.VLAN, event.IPVersion, strings.ToLower(event.Transport), nullString(event.Source.MAC), nullString(event.Destination.MAC), nullString(event.Source.IP), nullString(event.Destination.IP), event.Source.Port, event.Destination.Port, event.Packets, event.Bytes, valueOr(event.Direction, "unknown"), event.Observation, evidence, metadata, nullString(communityID))
	if err != nil {
		return storage.IngestResult{}, fmt.Errorf("insert observation: %w", err)
	}
	if command.RowsAffected() == 0 {
		if err := tx.Commit(ctx); err != nil {
			return storage.IngestResult{}, fmt.Errorf("commit duplicate ingestion: %w", err)
		}
		return storage.IngestResult{Duplicate: true}, nil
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
	assetEvent, representsAsset := assetIdentityEvent(event)
	if !representsAsset {
		result := storage.IngestResult{}
		if event.Source.IP != "" && event.Destination.IP != "" && event.Transport != "" {
			result.FlowID, err = upsertFlow(ctx, tx, event)
			if err != nil {
				return storage.IngestResult{}, err
			}
			persisted, persistErr := persistLocalFlowEnrichment(ctx, tx, result.FlowID, localEnrichment)
			if persistErr != nil {
				return storage.IngestResult{}, persistErr
			}
			if !localEnrichment.activationCurrent || !persisted || localEnrichment.enrichmentEndpointIP == "" {
				if err := rebuildFlowSearchEntry(ctx, tx, result.FlowID); err != nil {
					return storage.IngestResult{}, err
				}
			}
		}
		if err := s.ingestDomainEvidence(ctx, tx, event, "", result.FlowID, localEnrichment); err != nil {
			return storage.IngestResult{}, err
		}
		if err := s.ingestProtocolEvidence(ctx, tx, event, "", result.FlowID); err != nil {
			return storage.IngestResult{}, err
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

	assetID, created, conflictAssetID, err := resolveAsset(ctx, tx, assetEvent, localEnrichment)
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
		persisted, persistErr := persistLocalFlowEnrichment(ctx, tx, result.FlowID, localEnrichment)
		if persistErr != nil {
			return storage.IngestResult{}, persistErr
		}
		if !localEnrichment.activationCurrent || !persisted || localEnrichment.enrichmentEndpointIP == "" {
			if err := rebuildFlowSearchEntry(ctx, tx, result.FlowID); err != nil {
				return storage.IngestResult{}, err
			}
		}
	}
	if err := s.ingestDomainEvidence(ctx, tx, event, assetID, result.FlowID, localEnrichment); err != nil {
		return storage.IngestResult{}, err
	}
	if err := s.ingestProtocolEvidence(ctx, tx, event, assetID, result.FlowID); err != nil {
		return storage.IngestResult{}, err
	}
	if created && s.detectionEnabled("asset.new") {
		result.AlertID, err = upsertDetection(ctx, tx, "asset.new", "New asset observed", "informational", 0.95, assetID, "A source with a previously unseen strong identity was observed.", "Confirm the device owner, expected network location, and services.", event.Evidence, "asset.new:"+assetID, event.ObservedAt)
		if err != nil {
			return storage.IngestResult{}, err
		}
	}
	if !created && s.detectionEnabled("asset.returned_after_absence") {
		returnedAlertID, returnedErr := s.ingestReturnedAfterAbsence(ctx, tx, assetEvent, assetID, result.FlowID)
		if returnedErr != nil {
			return storage.IngestResult{}, returnedErr
		}
		if returnedAlertID != "" {
			result.AlertID = returnedAlertID
		}
	}
	if conflictAssetID != "" && s.detectionEnabled("identity.ip_conflict") {
		result.AlertID, err = upsertDetection(ctx, tx, "identity.ip_conflict", "IP address conflict", "high", 0.92, assetID, fmt.Sprintf("The address %s is currently attributed to both %s and %s using conflicting strong identity evidence.", assetEvent.Source.IP, assetID, conflictAssetID), "Check DHCP leases, duplicate static addressing, and MAC evidence before merging assets.", event.Evidence, "identity.ip_conflict:"+event.SensorID+":"+assetEvent.Source.IP, event.ObservedAt)
		if err != nil {
			return storage.IngestResult{}, err
		}
	}
	if conflictAssetID != "" {
		identityAlertID, identityErr := s.ingestIdentityChangeIntelligence(ctx, tx, assetEvent, assetID, conflictAssetID, result.FlowID)
		if identityErr != nil {
			return storage.IngestResult{}, identityErr
		}
		if identityAlertID != "" {
			result.AlertID = identityAlertID
		}
	}
	if event.Service != nil {
		isNew, serviceChange, err := upsertService(ctx, tx, assetID, event)
		if err != nil {
			return storage.IngestResult{}, err
		}
		if isNew && s.detectionEnabled("service.new") {
			result.AlertID, err = upsertDetection(ctx, tx, "service.new", "New listening service", "low", 0.9, assetID, fmt.Sprintf("A previously unseen %s service was observed on %s/%d.", event.Service.Name, event.Service.Protocol, event.Service.Port), "Confirm the service is expected and compare its fingerprint with the asset baseline.", event.Evidence, fmt.Sprintf("service.new:%s:%s:%d", assetID, event.Service.Protocol, event.Service.Port), event.ObservedAt)
			if err != nil {
				return storage.IngestResult{}, err
			}
		}
		if serviceChange.changed && s.detectionEnabled("service.version_changed") {
			metadata := map[string]any{"surface": "discovery", "subject": fmt.Sprintf("%s/%d", event.Service.Protocol, event.Service.Port), "flow_id": result.FlowID, "previous_product": serviceChange.previous.Product, "previous_version": serviceChange.previous.Version, "new_product": event.Service.Product, "new_version": event.Service.Version}
			why := fmt.Sprintf("Service %s/%d on asset %s changed from %s %s to %s %s. Software upgrades, banner changes, load-balancer rotation, or scan-fingerprint variance are common benign explanations.", event.Service.Protocol, event.Service.Port, assetID, valueOr(serviceChange.previous.Product, serviceChange.previous.Name), valueOr(serviceChange.previous.Version, "(no version)"), valueOr(event.Service.Product, event.Service.Name), valueOr(event.Service.Version, "(no version)"))
			result.AlertID, err = upsertDetectionWithMetadata(ctx, tx, "service.version_changed", "Listening service version changed", "medium", 0.8, assetID, why, "Confirm the change against patching or deployment history and compare the new fingerprint with the previous scan before escalating.", event.Evidence, metadata, fmt.Sprintf("service.version_changed:%s:%s:%d:%s", assetID, strings.ToLower(event.Service.Protocol), event.Service.Port, stableKey(event.Service.Product+"|"+event.Service.Version)), event.ObservedAt)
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

func canonicalizeEventMACs(event contracts.Event) (contracts.Event, error) {
	if event.Source.MAC != "" {
		canonical, err := eventvalidation.CanonicalMAC48(event.Source.MAC)
		if err != nil {
			return contracts.Event{}, fmt.Errorf("source.mac %w", err)
		}
		event.Source.MAC = canonical
	}
	if event.Destination.MAC != "" {
		canonical, err := eventvalidation.CanonicalMAC48(event.Destination.MAC)
		if err != nil {
			return contracts.Event{}, fmt.Errorf("destination.mac %w", err)
		}
		event.Destination.MAC = canonical
	}
	return event, nil
}

func resolveAsset(ctx context.Context, tx pgx.Tx, event contracts.Event, localEnrichment localFlowEnrichment) (assetID string, created bool, conflictAssetID string, err error) {
	normalizedMAC := strings.ToLower(event.Source.MAC)
	deviceType, vendor := classifyDevice(event)
	vendorSource := strings.TrimSpace(localEnrichment.assetVendorSource)
	if !localEnrichment.activationCurrent {
		vendorSource = ""
	}
	if vendorSource != "local-oui" {
		if vendor != "" {
			vendorSource = "observation"
		} else {
			vendorSource = ""
		}
	}
	if normalizedMAC != "" {
		err = tx.QueryRow(ctx, `SELECT asset_id FROM mac_addresses WHERE sensor_id=$1 AND address=$2`, event.SensorID, normalizedMAC).Scan(&assetID)
		if err != nil && err != pgx.ErrNoRows {
			return "", false, "", fmt.Errorf("resolve MAC identity: %w", err)
		}
	}
	// Address-only evidence can attribute a new observation to the one current
	// asset at that address, but it never merges two asset records.
	if assetID == "" && normalizedMAC == "" && event.Source.IP != "" {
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
		if _, err := tx.Exec(ctx, `INSERT INTO assets(id,display_name,device_type,vendor,vendor_source,local_oui_activation,identity_confidence,confidence_reason,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)`, assetID, displayName, deviceType, nullString(vendor), valueOr(vendorSource, "unknown"), localOUIActivation(vendorSource, localEnrichment.activationOrder), confidence, reason, event.ObservedAt); err != nil {
			return "", false, "", fmt.Errorf("create asset: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE assets SET
		last_seen=GREATEST(last_seen,$2),
		device_type=CASE WHEN device_type='unknown' AND $3<>'unknown' THEN $3 ELSE device_type END,
		vendor=CASE
			WHEN $5='local-oui' AND $6 AND local_oui_activation<=$7 AND (vendor IS NULL OR vendor_source='local-oui') THEN NULLIF($4,'')
			WHEN $5<>'local-oui' AND $4<>'' AND (vendor IS NULL OR vendor_source='local-oui') THEN $4
			ELSE vendor
		END,
		vendor_source=CASE
			WHEN $5='local-oui' AND $6 AND local_oui_activation<=$7 AND (vendor IS NULL OR vendor_source='local-oui') THEN 'local-oui'
			WHEN $5<>'local-oui' AND $4<>'' AND (vendor IS NULL OR vendor_source='local-oui') THEN $5
			ELSE vendor_source
		END,
		local_oui_activation=CASE
			WHEN $5='local-oui' AND $6 AND local_oui_activation<=$7 AND (vendor IS NULL OR vendor_source='local-oui') THEN $7
			WHEN $5<>'local-oui' AND $4<>'' AND (vendor IS NULL OR vendor_source='local-oui') THEN 0
			ELSE local_oui_activation
		END,
		version=version+1
		WHERE id=$1`, assetID, event.ObservedAt, deviceType, vendor, vendorSource, localEnrichment.activationCurrent, localEnrichment.activationOrder); err != nil {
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
	if err := rebuildAssetSearchEntry(ctx, tx, assetID); err != nil {
		return "", false, "", err
	}
	return assetID, created, conflictAssetID, nil
}

func localOUIActivation(vendorSource string, activation int64) int64 {
	if vendorSource == "local-oui" {
		return activation
	}
	return 0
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

func destinationRepresentsAsset(event contracts.Event) bool {
	if event.Kind != contracts.EventNetworkObservation {
		return false
	}
	if event.Destination.IP == "" {
		return event.Direction == "inbound" && (event.Destination.MAC != "" || event.Destination.Hostname != "")
	}
	address := net.ParseIP(event.Destination.IP)
	if address == nil {
		return false
	}
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || event.Direction == "inbound"
}

func assetIdentityEvent(event contracts.Event) (contracts.Event, bool) {
	if event.Kind == contracts.EventNetworkObservation && networkRolesReliable(event) {
		initiator, responder, outbound := networkRoles(event)
		if endpointRepresentsLocalAsset(initiator) || outbound {
			identity := event
			identity.Source, identity.Destination = initiator, responder
			return identity, true
		}
		if endpointRepresentsLocalAsset(responder) || strings.EqualFold(event.Direction, "inbound") {
			identity := event
			identity.Source, identity.Destination = responder, initiator
			return identity, true
		}
	}
	if sourceRepresentsAsset(event) {
		return event, true
	}
	if !destinationRepresentsAsset(event) {
		return event, false
	}
	identity := event
	identity.Source, identity.Destination = event.Destination, event.Source
	return identity, true
}

func endpointRepresentsLocalAsset(endpoint contracts.Endpoint) bool {
	if endpoint.IP == "" {
		return endpoint.MAC != "" || endpoint.Hostname != ""
	}
	address := net.ParseIP(endpoint.IP)
	return address != nil && (address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast())
}

func (s *Store) Quarantine(ctx context.Context, sensorID, eventID, reason string, raw []byte) error {
	if len(reason) > 2048 {
		reason = reason[:2048]
	}
	// Never retain a rejected event body. It may have been rejected precisely
	// because it crossed the metadata-only privacy boundary. The caller-provided
	// diagnostic is represented only by its bounded byte count.
	var diagnostic struct {
		BodyBytes int `json:"body_bytes"`
	}
	diagnosticBytes := len(raw)
	if json.Unmarshal(raw, &diagnostic) == nil && diagnostic.BodyBytes >= 0 {
		diagnosticBytes = diagnostic.BodyBytes
	}
	if diagnosticBytes > 1<<20 {
		diagnosticBytes = 1 << 20
	}
	document := map[string]any{"diagnostic_bytes": diagnosticBytes}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin quarantine: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('overwatch:quarantine:global'))`); err != nil {
		return fmt.Errorf("lock global quarantine capacity: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext(COALESCE($1,'')))`, sensorID); err != nil {
		return fmt.Errorf("lock quarantine capacity: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ingestion_failures WHERE id IN (
		SELECT id FROM ingestion_failures WHERE sensor_id IS NOT DISTINCT FROM $1 ORDER BY quarantined_at DESC,id DESC OFFSET 9999
	)`, nullString(sensorID)); err != nil {
		return fmt.Errorf("bound sensor quarantine: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ingestion_failures WHERE id IN (
		SELECT id FROM ingestion_failures ORDER BY quarantined_at DESC,id DESC OFFSET 99999
	)`); err != nil {
		return fmt.Errorf("bound global quarantine: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ingestion_failures(id,sensor_id,event_id,reason,raw_event) VALUES($1,$2,$3,$4,$5)`, ids.New(), nullString(sensorID), nullString(eventID), reason, document); err != nil {
		return fmt.Errorf("quarantine event: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit quarantine: %w", err)
	}
	return nil
}

func upsertFlow(ctx context.Context, tx pgx.Tx, event contracts.Event) (string, error) {
	type endpoint struct {
		ip   string
		port uint16
	}
	a := endpoint{canonicalIPAddress(event.Source.IP), event.Source.Port}
	b := endpoint{canonicalIPAddress(event.Destination.IP), event.Destination.Port}
	forward := true
	if b.ip < a.ip || (b.ip == a.ip && b.port < a.port) {
		a, b = b, a
		forward = false
	}
	addressFamily := 4
	if strings.Contains(a.ip, ":") || strings.Contains(b.ip, ":") {
		addressFamily = 6
	}
	firstSeen, lastSeen := flowTimeBounds(event)
	flowKey := fmt.Sprintf("%s|%d|%s|%s:%d|%s:%d|%d|%s", event.SensorID, addressFamily, strings.ToLower(event.Transport), a.ip, a.port, b.ip, b.port, event.VLAN, flowSessionKey(event, firstSeen))
	flowID := ids.New()
	initiatorIP, initiatorPort := canonicalIPAddress(event.Source.IP), event.Source.Port
	initiatorInferred := !networkRolesReliable(event)
	if value := metadataString(event.Metadata, "flow_initiator_ip"); value != "" {
		initiatorIP = canonicalIPAddress(value)
		initiatorPort = metadataUint16(event.Metadata, "flow_initiator_port", event.Source.Port)
		initiatorInferred = metadataBool(event.Metadata, "flow_initiator_inferred")
	}
	responderIP, responderPort := canonicalIPAddress(event.Destination.IP), event.Destination.Port
	if initiatorIP != canonicalIPAddress(event.Source.IP) || initiatorPort != event.Source.Port {
		responderIP, responderPort = canonicalIPAddress(event.Source.IP), event.Source.Port
	}
	packetsForward, packetsReverse, bytesForward, bytesReverse := uint64(0), uint64(0), uint64(0), uint64(0)
	originatorPackets, responderPackets, originatorBytes, responderBytes, directional, directionalErr := directionalFlowCounters(event.Metadata)
	if directionalErr != nil {
		return "", directionalErr
	}
	if directional {
		if forward {
			packetsForward, packetsReverse, bytesForward, bytesReverse = originatorPackets, responderPackets, originatorBytes, responderBytes
		} else {
			packetsForward, packetsReverse, bytesForward, bytesReverse = responderPackets, originatorPackets, responderBytes, originatorBytes
		}
	} else if forward {
		packetsForward, bytesForward = event.Packets, event.Bytes
	} else {
		packetsReverse, bytesReverse = event.Packets, event.Bytes
	}
	communityID := firstNonEmpty(event.CommunityID, metadataString(event.Metadata, "community_id"), metadataString(event.Metadata, "community_flow_id"))
	partial := event.Partial || metadataBool(event.Metadata, "partial")
	captureComplete := event.CaptureComplete
	if _, explicit := event.Metadata["capture_complete"]; explicit {
		captureComplete = metadataBool(event.Metadata, "capture_complete")
	} else if !partial && event.FlushReason == "" && metadataString(event.Metadata, "flush_reason") == "" {
		captureComplete = true
	}
	flushReason := firstNonEmpty(event.FlushReason, metadataString(event.Metadata, "flush_reason"))
	err := tx.QueryRow(ctx, `INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,vlan,direction,packets_forward,packets_reverse,bytes_forward,bytes_reverse,first_seen,last_seen,tcp_flags,initiator_ip,initiator_port,responder_ip,responder_port,initiator_inferred,community_id,partial,capture_complete,flush_reason)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)
		ON CONFLICT(flow_key) DO UPDATE SET packets_forward=flows.packets_forward+EXCLUDED.packets_forward,packets_reverse=flows.packets_reverse+EXCLUDED.packets_reverse,bytes_forward=flows.bytes_forward+EXCLUDED.bytes_forward,bytes_reverse=flows.bytes_reverse+EXCLUDED.bytes_reverse,first_seen=LEAST(flows.first_seen,EXCLUDED.first_seen),last_seen=GREATEST(flows.last_seen,EXCLUDED.last_seen),tcp_flags=flows.tcp_flags|EXCLUDED.tcp_flags,initiator_ip=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.initiator_ip ELSE flows.initiator_ip END,initiator_port=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.initiator_port ELSE flows.initiator_port END,responder_ip=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.responder_ip ELSE flows.responder_ip END,responder_port=CASE WHEN flows.initiator_inferred AND NOT EXCLUDED.initiator_inferred THEN EXCLUDED.responder_port ELSE flows.responder_port END,initiator_inferred=flows.initiator_inferred AND EXCLUDED.initiator_inferred,community_id=COALESCE(flows.community_id,EXCLUDED.community_id),partial=flows.partial OR EXCLUDED.partial,capture_complete=flows.capture_complete AND EXCLUDED.capture_complete,flush_reason=CASE WHEN EXCLUDED.flush_reason<>'' THEN EXCLUDED.flush_reason ELSE flows.flush_reason END
		RETURNING id`, flowID, flowKey, event.SensorID, addressFamily, strings.ToLower(event.Transport), a.ip, a.port, b.ip, b.port, event.VLAN, valueOr(event.Direction, "unknown"), packetsForward, packetsReverse, bytesForward, bytesReverse, firstSeen, lastSeen, event.TCPFlags, initiatorIP, initiatorPort, responderIP, responderPort, initiatorInferred, nullString(communityID), partial, captureComplete, flushReason).Scan(&flowID)
	if err != nil {
		return "", fmt.Errorf("upsert flow: %w", err)
	}
	flowSearchTerms := boundedSearchTerms(flowID, communityID, event.Source.IP, event.Source.MAC, event.Source.Hostname, event.Destination.IP, event.Destination.MAC, event.Destination.Hostname, event.JA4, metadataSearchTerms(event.Metadata))
	_, err = tx.Exec(ctx, `INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at) VALUES('flow',$1,$2,$3,$4,$5,$6)
		ON CONFLICT(resource_type,resource_id) DO UPDATE SET subtitle=EXCLUDED.subtitle,route=EXCLUDED.route,terms=EXCLUDED.terms,occurred_at=GREATEST(search_entries.occurred_at,EXCLUDED.occurred_at)`, flowID, "Flow "+strings.ToUpper(event.Transport), event.Source.IP+" → "+event.Destination.IP, "#flows?id="+flowID, flowSearchTerms, lastSeen)
	if err != nil {
		return "", fmt.Errorf("index flow search: %w", err)
	}
	return flowID, nil
}

func flowTimeBounds(event contracts.Event) (time.Time, time.Time) {
	firstSeen, lastSeen := event.ObservedAt, event.ObservedAt
	parse := func(key string) (time.Time, bool) {
		raw := metadataString(event.Metadata, key)
		if raw == "" || len(raw) > 64 {
			return time.Time{}, false
		}
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		return parsed, err == nil
	}
	if parsed, ok := parse("flow_first_seen"); ok {
		firstSeen = parsed
	}
	if parsed, ok := parse("flow_last_seen"); ok {
		lastSeen = parsed
	}
	const maximumAggregateSpan = 30 * 24 * time.Hour
	if firstSeen.After(lastSeen) || lastSeen.Sub(firstSeen) > maximumAggregateSpan || lastSeen.After(event.ObservedAt.Add(10*time.Minute)) {
		return event.ObservedAt, event.ObservedAt
	}
	return firstSeen, lastSeen
}

func flowSessionKey(event contracts.Event, firstSeen time.Time) string {
	for _, key := range []string{"suricata_flow_id", "adapter_flow_id", "zeek_uid"} {
		if value := metadataString(event.Metadata, key); value != "" && len(value) <= 192 {
			return key + ":" + stableKey(value)
		}
	}
	if metadataString(event.Metadata, "flow_first_seen") != "" {
		return "aggregate:" + firstSeen.UTC().Format(time.RFC3339Nano)
	}
	// Events without an adapter-native session identifier use a bounded five-
	// minute correlation window. This avoids lifetime merging when a socket tuple
	// is reused while still combining adjacent directional metadata records.
	return "window:" + event.ObservedAt.UTC().Truncate(5*time.Minute).Format(time.RFC3339)
}

func canonicalIPAddress(value string) string {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return strings.TrimSpace(value)
	}
	return address.Unmap().String()
}

func directionalFlowCounters(metadata map[string]any) (originatorPackets, responderPackets, originatorBytes, responderBytes uint64, present bool, err error) {
	keySets := [][4]string{
		{"packets_originator", "packets_responder", "bytes_originator", "bytes_responder"},
		{"packets_to_server", "packets_to_client", "bytes_to_server", "bytes_to_client"},
	}
	for _, keys := range keySets {
		_, firstPresent := metadata[keys[0]]
		_, secondPresent := metadata[keys[1]]
		_, thirdPresent := metadata[keys[2]]
		_, fourthPresent := metadata[keys[3]]
		if !firstPresent && !secondPresent && !thirdPresent && !fourthPresent {
			continue
		}
		if !firstPresent || !secondPresent || !thirdPresent || !fourthPresent {
			return 0, 0, 0, 0, false, errors.New("directional flow counters must be complete")
		}
		values := make([]uint64, 4)
		for index, key := range keys {
			value, ok := metadataUint64Exact(metadata[key])
			if !ok || value > math.MaxInt64 {
				return 0, 0, 0, 0, false, fmt.Errorf("directional flow counter %s is invalid", key)
			}
			values[index] = value
		}
		return values[0], values[1], values[2], values[3], true, nil
	}
	return 0, 0, 0, 0, false, nil
}

func metadataUint64Exact(value any) (uint64, bool) {
	switch typed := value.(type) {
	case uint64:
		return typed, true
	case uint:
		return uint64(typed), true
	case uint32:
		return uint64(typed), true
	case uint16:
		return uint64(typed), true
	case uint8:
		return uint64(typed), true
	case int:
		if typed < 0 {
			return 0, false
		}
		return uint64(typed), true
	case int64:
		if typed < 0 {
			return 0, false
		}
		return uint64(typed), true
	case int32:
		if typed < 0 {
			return 0, false
		}
		return uint64(typed), true
	case float64:
		if typed < 0 || typed > math.MaxInt64 || math.Trunc(typed) != typed {
			return 0, false
		}
		return uint64(typed), true
	case json.Number:
		parsed, parseErr := typed.Int64()
		if parseErr != nil || parsed < 0 {
			return 0, false
		}
		return uint64(parsed), true
	default:
		return 0, false
	}
}

type serviceFingerprintChange struct {
	previous contracts.Service
	changed  bool
}

func upsertService(ctx context.Context, tx pgx.Tx, assetID string, event contracts.Event) (bool, serviceFingerprintChange, error) {
	change := serviceFingerprintChange{}
	var active bool
	var previousLastSeen time.Time
	queryErr := tx.QueryRow(ctx, `SELECT name,product,version,extra_info,active,last_seen FROM services WHERE asset_id=$1 AND protocol=$2 AND port=$3 FOR UPDATE`, assetID, strings.ToLower(event.Service.Protocol), event.Service.Port).Scan(&change.previous.Name, &change.previous.Product, &change.previous.Version, &change.previous.ExtraInfo, &active, &previousLastSeen)
	if queryErr != nil && queryErr != pgx.ErrNoRows {
		return false, change, fmt.Errorf("load prior service fingerprint: %w", queryErr)
	}
	change.previous.Protocol = strings.ToLower(event.Service.Protocol)
	change.previous.Port = event.Service.Port
	if queryErr == nil && !event.ObservedAt.Before(previousLastSeen) {
		change.changed = change.previous.Name != event.Service.Name || change.previous.Product != event.Service.Product || change.previous.Version != event.Service.Version || change.previous.ExtraInfo != event.Service.ExtraInfo
	}
	serviceID := ids.New()
	created := false
	err := tx.QueryRow(ctx, `INSERT INTO services(id,asset_id,protocol,port,name,product,version,extra_info,confidence,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)
		ON CONFLICT(asset_id,protocol,port) DO UPDATE SET name=CASE WHEN EXCLUDED.last_seen>=services.last_seen THEN EXCLUDED.name ELSE services.name END,product=CASE WHEN EXCLUDED.last_seen>=services.last_seen THEN EXCLUDED.product ELSE services.product END,version=CASE WHEN EXCLUDED.last_seen>=services.last_seen THEN EXCLUDED.version ELSE services.version END,extra_info=CASE WHEN EXCLUDED.last_seen>=services.last_seen THEN EXCLUDED.extra_info ELSE services.extra_info END,confidence=CASE WHEN EXCLUDED.last_seen>=services.last_seen THEN EXCLUDED.confidence ELSE services.confidence END,first_seen=LEAST(services.first_seen,EXCLUDED.first_seen),last_seen=GREATEST(services.last_seen,EXCLUDED.last_seen),active=CASE WHEN EXCLUDED.last_seen>=services.last_seen THEN true ELSE services.active END
		RETURNING id,(xmax=0)`, serviceID, assetID, strings.ToLower(event.Service.Protocol), event.Service.Port, event.Service.Name, event.Service.Product, event.Service.Version, event.Service.ExtraInfo, event.Service.Confidence, event.ObservedAt).Scan(&serviceID, &created)
	if err != nil {
		return false, change, fmt.Errorf("upsert service: %w", err)
	}
	fingerprint, _ := json.Marshal(event.Service)
	if _, err := tx.Exec(ctx, `INSERT INTO service_observations(id,service_id,event_id,observed_at,fingerprint) VALUES($1,$2,$3,$4,$5)`, ids.New(), serviceID, event.EventID, event.ObservedAt, fingerprint); err != nil {
		return false, change, fmt.Errorf("insert service observation: %w", err)
	}
	return created, change, nil
}

func upsertDetection(ctx context.Context, tx pgx.Tx, ruleID, title, severity string, confidence float64, assetID, why, recommendation string, evidence []contracts.Evidence, dedupKey string, occurredAt time.Time) (string, error) {
	return upsertDetectionWithMetadata(ctx, tx, ruleID, title, severity, confidence, assetID, why, recommendation, evidence, nil, dedupKey, occurredAt)
}

func upsertDetectionWithMetadata(ctx context.Context, tx pgx.Tx, ruleID, title, severity string, confidence float64, assetID, why, recommendation string, evidence []contracts.Evidence, metadata map[string]any, dedupKey string, occurredAt time.Time) (string, error) {
	title = boundedString(strings.TrimSpace(title), 512)
	if title == "" {
		title = "Detection"
	}
	detectionID, alertID := ids.New(), ids.New()
	evidenceJSON, _ := json.Marshal(evidence)
	metadataJSON, _ := json.Marshal(metadata)
	if metadata == nil {
		metadataJSON = []byte("{}")
	}
	flowID := ""
	if metadata != nil {
		flowID = mapString(metadata, "flow_id")
	}
	err := tx.QueryRow(ctx, `INSERT INTO detections(id,rule_id,asset_id,flow_id,title,severity,confidence,why,recommendation,evidence,metadata,dedup_key,first_occurrence,last_occurrence)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13)
		ON CONFLICT(dedup_key) DO UPDATE SET first_occurrence=LEAST(detections.first_occurrence,EXCLUDED.first_occurrence),last_occurrence=GREATEST(detections.last_occurrence,EXCLUDED.last_occurrence),occurrence_count=detections.occurrence_count+1,evidence=CASE WHEN EXCLUDED.last_occurrence>=detections.last_occurrence THEN EXCLUDED.evidence ELSE detections.evidence END,metadata=CASE WHEN EXCLUDED.last_occurrence>=detections.last_occurrence THEN EXCLUDED.metadata ELSE detections.metadata END,why=CASE WHEN EXCLUDED.last_occurrence>=detections.last_occurrence THEN EXCLUDED.why ELSE detections.why END,recommendation=CASE WHEN EXCLUDED.last_occurrence>=detections.last_occurrence THEN EXCLUDED.recommendation ELSE detections.recommendation END,confidence=GREATEST(detections.confidence,EXCLUDED.confidence),flow_id=COALESCE(detections.flow_id,EXCLUDED.flow_id)
		RETURNING id`, detectionID, ruleID, nullString(assetID), nullString(flowID), title, severity, confidence, why, recommendation, evidenceJSON, metadataJSON, dedupKey, occurredAt).Scan(&detectionID)
	if err != nil {
		return "", fmt.Errorf("upsert detection: %w", err)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO alerts(id,detection_id) VALUES($1,$2) ON CONFLICT(detection_id) DO UPDATE SET updated_at=now() RETURNING id`, alertID, detectionID).Scan(&alertID); err != nil {
		return "", fmt.Errorf("upsert alert: %w", err)
	}
	if err := correlateInvestigation(ctx, tx, detectionID, ruleID, title, confidence, assetID, why, recommendation, evidence, metadataValue(metadata), occurredAt); err != nil {
		return "", err
	}
	alertTerms := boundedSearchTerms(alertID, detectionID, ruleID, title, severity, assetID, flowID, metadataSearchTerms(metadata))
	if _, err := tx.Exec(ctx, `INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at) VALUES('alert',$1,$2,$3,$4,$5,$6)
		ON CONFLICT(resource_type,resource_id) DO UPDATE SET title=EXCLUDED.title,subtitle=EXCLUDED.subtitle,route=EXCLUDED.route,terms=EXCLUDED.terms,occurred_at=GREATEST(search_entries.occurred_at,EXCLUDED.occurred_at)`, alertID, title, boundedString(ruleID+" · "+severity, 1024), "#alerts?id="+alertID, alertTerms, occurredAt); err != nil {
		return "", fmt.Errorf("index alert search: %w", err)
	}
	return alertID, nil
}

func metadataSearchTerms(metadata map[string]any) []any {
	keys := []string{
		"community_id", "community_flow_id", "ja4", "flow_id", "sensor_id", "subject",
		"destination_ip", "destination_domain", "registrable_domain", "remote_domain",
		"dns_question", "tls_server_name", "quic_server_name", "server_name",
		"destination_asn", "destination_asn_organization", "destination_network_prefix",
		"cloud_provider", "cloud_service", "cloud_region", "cloud_network_prefix",
		"process_path", "executable", "signature_id", "signature", "category",
	}
	values := make([]any, 0, len(keys))
	for _, key := range keys {
		if value, exists := metadata[key]; exists && value != nil {
			values = append(values, value)
			if key == "process_path" || key == "executable" {
				path := strings.TrimSpace(fmt.Sprint(value))
				parts := strings.FieldsFunc(path, func(character rune) bool { return character == '/' || character == '\\' })
				if len(parts) > 0 {
					values = append(values, parts[len(parts)-1])
				}
				values = append(values, strings.NewReplacer("/", " ", "\\", " ", "-", " ", ".", " ", "_", " ").Replace(path))
			}
		}
	}
	return values
}

func boundedSearchTerms(values ...any) string {
	const maximum = 8192
	var builder strings.Builder
	for _, value := range values {
		switch typed := value.(type) {
		case []any:
			for _, item := range typed {
				appendSearchTerm(&builder, fmt.Sprint(item), maximum)
			}
		case []string:
			for _, item := range typed {
				appendSearchTerm(&builder, item, maximum)
			}
		default:
			appendSearchTerm(&builder, fmt.Sprint(value), maximum)
		}
		if builder.Len() >= maximum {
			break
		}
	}
	return strings.TrimSpace(builder.String())
}

func appendSearchTerm(builder *strings.Builder, value string, maximum int) {
	value = strings.TrimSpace(value)
	if value == "" || value == "<nil>" || builder.Len() >= maximum {
		return
	}
	if builder.Len() > 0 {
		builder.WriteByte(' ')
	}
	remaining := maximum - builder.Len()
	if len(value) > remaining {
		value = boundedString(value, remaining)
	}
	builder.WriteString(value)
}

func metadataValue(metadata map[string]any) map[string]any {
	if metadata == nil {
		return map[string]any{}
	}
	return metadata
}

func (s *Store) ingestHealth(ctx context.Context, tx pgx.Tx, event contracts.Event) error {
	health := event.Health
	capabilities := make([]string, len(health.Capabilities))
	for index := range health.Capabilities {
		capabilities[index] = string(health.Capabilities[index])
	}
	coverageMode := health.CoverageMode
	if !coverageMode.Valid() {
		coverageMode = contracts.CoverageUnknown
	}
	if _, err := tx.Exec(ctx, `UPDATE sensors SET capture_state=$2,coverage_mode=$3,capabilities=$4,packet_rate=$5,packet_drops=$6,decode_failures=$7,flow_table_entries=$8,flow_table_capacity=$9,capacity_flow_flushes=$10,event_queue_entries=$11,event_queue_capacity=$12,spool_bytes=$13,spool_capacity_bytes=$14,spool_rejected_events=$15,last_successful_delivery=$16,capture_ingestion_lag_ms=$17,clock_drift_ms=$18,last_heartbeat=$19,updated_at=now() WHERE id=$1`, event.SensorID, health.CaptureState, coverageMode, capabilities, health.PacketRate, health.PacketDrops, health.DecodeFailures, health.FlowTableEntries, health.FlowTableCapacity, health.CapacityFlowFlushes, health.EventQueueEntries, health.EventQueueCapacity, health.SpoolBytes, health.SpoolCapacityBytes, health.SpoolRejectedEvents, health.LastSuccessfulDelivery, health.CaptureToIngestionLagMS, health.ClockDriftMS, event.ObservedAt); err != nil {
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
