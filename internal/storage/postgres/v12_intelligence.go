package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

func (s *Store) ingestProtocolEvidence(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) error {
	initiator, _, _ := networkRoles(event)
	if metadataString(event.Metadata, "aggregate_direction") != "" && canonicalIPAddress(event.Source.IP) != canonicalIPAddress(initiator.IP) {
		return nil
	}
	adapter := strings.ToLower(metadataString(event.Metadata, "adapter"))
	eventType := strings.ToLower(metadataString(event.Metadata, "suricata_event_type"))
	if adapter == "suricata" && eventType != "" {
		allowed := map[string]bool{"alert": true, "flow": true, "dns": true, "tls": true, "quic": true, "anomaly": true, "stats": true, "dhcp": true, "fileinfo": true}
		if !allowed[eventType] {
			return fmt.Errorf("unsupported Suricata evidence type %q", eventType)
		}
		boundedMetadata := boundedEvidenceMetadata(event.Metadata)
		encoded, _ := json.Marshal(boundedMetadata)
		communityID := firstNonEmpty(event.CommunityID, metadataString(event.Metadata, "community_id"), metadataString(event.Metadata, "community_flow_id"))
		_, err := tx.Exec(ctx, `INSERT INTO suricata_evidence(id,event_id,sensor_id,event_type,native_flow_id,community_id,signature_id,signature_revision,signature_text,category,severity,action,source_ip,source_port,destination_ip,destination_port,protocol,metadata,observed_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
			ON CONFLICT(event_id) DO NOTHING`, ids.New(), event.EventID, event.SensorID, eventType, metadataString(event.Metadata, "suricata_flow_id"), communityID, nullablePositiveInt64(metadataInt64(event.Metadata, "signature_id")), nullablePositiveInt(metadataInt(event.Metadata, "signature_revision")), boundedString(metadataString(event.Metadata, "signature"), 1024), boundedString(metadataString(event.Metadata, "category"), 256), nullableNonnegativeInt(metadataInt(event.Metadata, "severity")), boundedString(metadataString(event.Metadata, "action"), 64), nullString(event.Source.IP), event.Source.Port, nullString(event.Destination.IP), event.Destination.Port, boundedString(event.Transport, 32), encoded, event.ObservedAt)
		if err != nil {
			return fmt.Errorf("persist Suricata evidence: %w", err)
		}
		if eventType == "alert" {
			signature := firstNonEmpty(metadataString(event.Metadata, "signature"), "Suricata signature matched")
			remote := remoteEnrichmentEndpoint(event)
			affected := event.Source
			if destinationRepresentsAsset(event) && !sourceRepresentsAsset(event) {
				affected = event.Destination
			}
			why := fmt.Sprintf("Suricata reported %s for %s to %s. This is signature evidence and can produce false positives; review the linked flow, rule metadata, and adjacent activity.", signature, endpointLabel(event.Source), endpointLabel(event.Destination))
			metadata := map[string]any{
				"surface": "network", "suricata": true, "signature_id": metadataInt64(event.Metadata, "signature_id"),
				"signature": signature, "category": metadataString(event.Metadata, "category"), "action": metadataString(event.Metadata, "action"),
				"flow_id": flowID, "community_id": communityID, "sensor_id": event.SensorID,
				"destination_ip": remote.IP, "subject": remote.IP, "affected_ip": affected.IP,
			}
			confidence, coveredWhy := applyCoverageContext(event, 0.92, metadata, why)
			for _, key := range []string{"destination_asn", "destination_asn_organization", "destination_network_prefix", "cloud_provider", "cloud_service", "cloud_region", "process_path", "executable"} {
				if value, exists := event.Metadata[key]; exists {
					metadata[key] = value
				}
			}
			severity := "high"
			if metadataInt(event.Metadata, "severity") >= 3 {
				severity = "medium"
			}
			_, err = upsertDetectionWithMetadata(ctx, tx, "suricata.alert", signature, severity, confidence, assetID, coveredWhy, "Inspect the signature references, affected asset, related Community ID, and adjacent evidence before containment.", event.Evidence, metadata, fmt.Sprintf("suricata.alert:%s:%d:%s", event.SensorID, metadataInt64(event.Metadata, "signature_id"), stableKey(firstNonEmpty(communityID, event.Source.IP+event.Destination.IP))), event.ObservedAt)
			if err != nil {
				return err
			}
		}
	}

	ja4 := firstNonEmpty(event.JA4, metadataString(event.Metadata, "ja4"), metadataString(event.Metadata, "ja4_fingerprint"))
	if validJA4(ja4) {
		initiator, responder, _ := networkRoles(event)
		identityEvent, _ := assetIdentityEvent(event)
		clientAssetID := ""
		if networkRolesReliable(event) && assetID != "" && identityEvent.Source.IP == initiator.IP {
			clientAssetID = assetID
		}
		domain := normalizeDomain(firstNonEmpty(metadataString(event.Metadata, "tls_server_name"), metadataString(event.Metadata, "quic_server_name"), responder.Hostname))
		destinationASN := int64(0)
		if remoteEnrichmentEndpoint(event).IP == responder.IP {
			destinationASN = metadataInt64(event.Metadata, "destination_asn")
		}
		var previousDistinct, priorAssetCount int
		seenBefore := false
		previousDestinationJA4 := ""
		if clientAssetID != "" {
			if err := tx.QueryRow(ctx, `SELECT count(DISTINCT ja4) FROM ja4_observations WHERE asset_id=$1`, clientAssetID).Scan(&previousDistinct); err != nil {
				return fmt.Errorf("count asset JA4 baseline: %w", err)
			}
			seenBefore = ja4SeenForAsset(ctx, tx, clientAssetID, ja4, event.ObservedAt)
			if domain != "" {
				err := tx.QueryRow(ctx, `SELECT ja4 FROM ja4_observations WHERE asset_id=$1 AND destination_domain=$2 AND ja4<>$3 ORDER BY last_seen DESC LIMIT 1`, clientAssetID, domain, ja4).Scan(&previousDestinationJA4)
				if err != nil && err != pgx.ErrNoRows {
					return fmt.Errorf("load destination JA4 baseline: %w", err)
				}
			}
		}
		if err := tx.QueryRow(ctx, `SELECT count(DISTINCT asset_id) FROM ja4_observations WHERE ja4=$1`, ja4).Scan(&priorAssetCount); err != nil {
			return fmt.Errorf("count JA4 network rarity: %w", err)
		}
		_, err := tx.Exec(ctx, `INSERT INTO ja4_observations(id,ja4,asset_id,sensor_id,source_ip,destination_ip,destination_domain,destination_asn,evidence_source,first_seen,last_seen)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)
			ON CONFLICT (ja4,sensor_id,asset_id,source_ip,destination_ip,destination_domain) DO UPDATE SET last_seen=GREATEST(ja4_observations.last_seen,EXCLUDED.last_seen),occurrence_count=ja4_observations.occurrence_count+CASE WHEN EXCLUDED.last_seen>ja4_observations.last_seen THEN 1 ELSE 0 END`, ids.New(), ja4, nullString(clientAssetID), event.SensorID, nullString(initiator.IP), nullString(responder.IP), domain, nullablePositiveInt64(destinationASN), valueOr(adapter, valueOr(event.Observation, "protocol-adapter")), event.ObservedAt)
		if err != nil {
			return fmt.Errorf("upsert JA4 evidence: %w", err)
		}
		if clientAssetID != "" && previousDistinct >= 3 && !seenBefore {
			metadata := map[string]any{"surface": "network", "ja4": ja4, "flow_id": flowID, "community_id": firstNonEmpty(event.CommunityID, metadataString(event.Metadata, "community_id")), "destination_ip": responder.IP, "destination_domain": domain, "destination_asn": destinationASN, "subject": ja4, "baseline_sample_count": previousDistinct, "baseline_mature": true, "prior_network_asset_count": priorAssetCount}
			ruleID, title, severity, confidence := "tls.new_fingerprint_for_asset", "New TLS fingerprint for asset", "low", 0.72
			why := fmt.Sprintf("Asset %s used JA4 %s after a mature baseline containing %d other fingerprints. JA4 is a client-hello fingerprint, not proof of application identity.", clientAssetID, ja4, previousDistinct)
			if previousDestinationJA4 != "" {
				ruleID, title, severity, confidence = "tls.fingerprint_changed", "TLS fingerprint changed for destination", "medium", 0.8
				metadata["previous_ja4"] = previousDestinationJA4
				why = fmt.Sprintf("Asset %s changed from JA4 %s to %s when contacting %s after a mature %d-fingerprint baseline. Browser, library, TLS-stack, or software updates are common explanations; JA4 is not proof of application identity.", clientAssetID, previousDestinationJA4, ja4, firstNonEmpty(domain, responder.IP), previousDistinct)
			} else if priorAssetCount <= 1 {
				ruleID, title, severity, confidence = "tls.rare_fingerprint", "Rare TLS fingerprint for this network", "medium", 0.76
				why = fmt.Sprintf("Asset %s used new JA4 %s after a mature %d-fingerprint baseline, and at most %d other observed assets had used it. Sparse local history can make ordinary software appear rare; JA4 is not application proof.", clientAssetID, ja4, previousDistinct, priorAssetCount)
			}
			confidence, why = applyCoverageContext(event, confidence, metadata, why)
			if _, err := upsertDetectionWithMetadata(ctx, tx, ruleID, title, severity, confidence, clientAssetID, why, "Compare the fingerprint with the asset role, destination, software-update history, network rarity, and related Suricata evidence.", event.Evidence, metadata, ruleID+":"+clientAssetID+":"+ja4+":"+stableKey(domain), event.ObservedAt); err != nil {
				return err
			}
		}
	}
	return s.updateBehavioralBaselines(ctx, tx, event, assetID, flowID)
}

func (s *Store) updateBehavioralBaselines(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) error {
	if assetID == "" || event.Kind != contracts.EventNetworkObservation {
		return nil
	}
	initiator, responder, _ := networkRoles(event)
	identityEvent, representsAsset := assetIdentityEvent(event)
	if !networkRolesReliable(event) || !representsAsset || identityEvent.Source.IP != initiator.IP {
		return nil
	}
	// Native packet aggregation emits one event per observed direction. Learn
	// client behavior once, from the initiator-to-responder event, rather than
	// double-counting the reverse aggregate and its ephemeral client port.
	if metadataString(event.Metadata, "aggregate_direction") != "" && event.Source.IP != initiator.IP {
		return nil
	}
	type observation struct {
		dimension, value, ruleID, title string
		historicalAliases               []string
	}
	values := []observation{}
	if event.Transport != "" {
		values = append(values, observation{dimension: "protocols", value: strings.ToLower(event.Transport), ruleID: "network.new_protocol_for_asset", title: "New protocol for asset"})
	}
	if responder.Port > 0 {
		values = append(values, observation{dimension: "remote-ports", value: fmt.Sprint(responder.Port), ruleID: "network.new_remote_port_for_asset", title: "New remote port for asset"})
	}
	if net.ParseIP(responder.IP) != nil {
		values = append(values, observation{dimension: "remote-destinations", value: responder.IP, ruleID: "network.rare_destination", title: "Rare destination across the observed network"})
	}
	domain := normalizeDomain(firstNonEmpty(metadataString(event.Metadata, "tls_server_name"), metadataString(event.Metadata, "quic_server_name"), responder.Hostname, metadataString(event.Metadata, "dns_question")))
	if domain != "" {
		managed, legacy := s.activeRegistrableDomainHints(ctx, domain)
		if managed != "" {
			aliases := []string{}
			if legacy != "" && legacy != managed {
				aliases = append(aliases, legacy)
			}
			values = append(values, observation{dimension: "registrable-domains", value: managed, ruleID: "network.new_domain_for_asset", title: "New domain for asset", historicalAliases: aliases})
		}
	}
	if asn := metadataInt64(event.Metadata, "destination_asn"); asn > 0 {
		values = append(values, observation{dimension: "destination-asns", value: fmt.Sprint(asn), ruleID: "network.new_asn_for_asset", title: "New ASN for asset"})
	}
	values = append(values, observation{dimension: "active-hours", value: fmt.Sprintf("%02d", event.ObservedAt.UTC().Hour()), ruleID: "network.unusual_time_of_day", title: "Activity outside baseline hours"})

	const baselineWindow = 30 * 24 * time.Hour
	for _, observed := range values {
		if observed.value == "" {
			continue
		}
		var stateJSON []byte
		var sampleCount int
		var mature bool
		var windowStart time.Time
		err := tx.QueryRow(ctx, `SELECT state,sample_count,mature,window_start FROM behavioral_baselines WHERE asset_id=$1 AND dimension=$2 FOR UPDATE`, assetID, observed.dimension).Scan(&stateJSON, &sampleCount, &mature, &windowStart)
		state := baselineState{Values: map[string]int{}}
		if err != nil && err != pgx.ErrNoRows {
			return fmt.Errorf("load %s baseline: %w", observed.dimension, err)
		}
		if err == nil {
			_ = json.Unmarshal(stateJSON, &state)
			if state.Values == nil {
				state.Values = map[string]int{}
			}
			if event.ObservedAt.Before(windowStart) {
				continue
			}
		}
		resetWindow := err == nil && event.ObservedAt.Sub(windowStart) >= baselineWindow
		if resetWindow {
			state = baselineState{Values: map[string]int{}}
			sampleCount = 0
			mature = false
			windowStart = event.ObservedAt
		}
		prior := state.Values[observed.value]
		for _, alias := range observed.historicalAliases {
			if state.Values[alias] > prior {
				prior = state.Values[alias]
			}
		}
		if mature && prior == 0 && s.detectionEnabled(observed.ruleID) {
			priorValues := baselineKeys(state.Values, 12)
			metadata := map[string]any{"surface": "network", "baseline_dimension": observed.dimension, "baseline_window_start": windowStart, "baseline_window": baselineWindow.String(), "baseline_sample_count": sampleCount, "prior_values": priorValues, "new_value": observed.value, "baseline_mature": true, "flow_id": flowID, "destination_ip": responder.IP, "destination_port": responder.Port, "subject": observed.value}
			switch observed.dimension {
			case "registrable-domains":
				metadata["registrable_domain"] = observed.value
				metadata["destination_domain"] = observed.value
			case "destination-asns":
				metadata["destination_asn"] = observed.value
			case "remote-ports":
				metadata["destination_port"] = observed.value
			}
			why := fmt.Sprintf("Asset %s produced new %s value %q after %d samples in the rolling window since %s. Prior bounded values were %s.", assetID, observed.dimension, observed.value, sampleCount, windowStart.UTC().Format(time.RFC3339), strings.Join(priorValues, ", "))
			emit := true
			if observed.ruleID == "network.rare_destination" {
				priorAssets, priorObservations, rarityErr := boundedDestinationRarity(ctx, tx, event, responder.IP)
				if rarityErr != nil {
					return rarityErr
				}
				metadata["network_prior_asset_count"] = priorAssets
				metadata["network_prior_observation_count"] = priorObservations
				metadata["network_rarity_window"] = baselineWindow.String()
				emit = priorAssets <= 1 && priorObservations < 3
				why = fmt.Sprintf("Asset %s contacted new destination %s after %d mature baseline samples; bounded network history for the prior 30 days contained %d observations from %d assets. Sparse coverage can make ordinary destinations appear rare.", assetID, responder.IP, sampleCount, priorObservations, priorAssets)
			}
			confidence, why := applyCoverageContext(event, 0.68, metadata, why)
			if emit {
				if _, err := upsertDetectionWithMetadata(ctx, tx, observed.ruleID, observed.title, "low", confidence, assetID, why, "Confirm whether an operator change, software update, role change, or expected infrastructure explains the novelty.", event.Evidence, metadata, observed.ruleID+":"+assetID+":"+stableKey(observed.value), event.ObservedAt); err != nil {
					return err
				}
			}
		}
		if state.Values[observed.value] < 100000 {
			state.Values[observed.value]++
		}
		state.Values = trimBaselineValues(state.Values, 128, observed.value)
		stateJSON, _ = json.Marshal(state)
		if err == pgx.ErrNoRows {
			_, err = tx.Exec(ctx, `INSERT INTO behavioral_baselines(id,asset_id,dimension,window_start,window_end,sample_count,mature,state) VALUES($1,$2,$3,$4,$4,1,false,$5)`, ids.New(), assetID, observed.dimension, event.ObservedAt, stateJSON)
		} else if resetWindow {
			_, err = tx.Exec(ctx, `UPDATE behavioral_baselines SET window_start=$3,window_end=$3,sample_count=1,mature=false,state=$4,updated_at=now() WHERE asset_id=$1 AND dimension=$2`, assetID, observed.dimension, event.ObservedAt, stateJSON)
		} else {
			_, err = tx.Exec(ctx, `UPDATE behavioral_baselines SET window_end=GREATEST(window_end,$3),sample_count=LEAST(sample_count+1,100000),mature=(sample_count+1)>=5,state=$4,updated_at=now() WHERE asset_id=$1 AND dimension=$2`, assetID, observed.dimension, event.ObservedAt, stateJSON)
		}
		if err != nil {
			return fmt.Errorf("update %s baseline: %w", observed.dimension, err)
		}
	}
	if err := s.updateOutboundVolumeBaseline(ctx, tx, event, assetID, flowID); err != nil {
		return err
	}
	return s.detectRoleMismatch(ctx, tx, event, assetID, flowID)
}

func boundedDestinationRarity(ctx context.Context, tx pgx.Tx, event contracts.Event, destinationIP string) (int, int, error) {
	var assetCount, observationCount int
	err := tx.QueryRow(ctx, `SELECT count(DISTINCT asset_id),count(*) FROM (
		SELECT asset_id FROM observations
		WHERE destination_ip=$1 AND event_id<>$2 AND asset_id IS NOT NULL
		AND observed_at BETWEEN $3::timestamptz-interval '30 days' AND $3
		ORDER BY observed_at DESC,event_id DESC LIMIT 2048
	) bounded`, destinationIP, event.EventID, event.ObservedAt).Scan(&assetCount, &observationCount)
	if err != nil {
		return 0, 0, fmt.Errorf("measure bounded destination rarity: %w", err)
	}
	return assetCount, observationCount, nil
}

type baselineState struct {
	Values  map[string]int `json:"values,omitempty"`
	Samples []uint64       `json:"samples,omitempty"`
}

func (s *Store) updateOutboundVolumeBaseline(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) error {
	_, _, outbound := networkRoles(event)
	observedBytes := outboundObservationBytes(event)
	if !outbound || observedBytes == 0 {
		return nil
	}
	const dimension = "outbound-bytes"
	var stateJSON []byte
	var sampleCount int
	var windowStart time.Time
	err := tx.QueryRow(ctx, `SELECT state,sample_count,window_start FROM behavioral_baselines WHERE asset_id=$1 AND dimension=$2 FOR UPDATE`, assetID, dimension).Scan(&stateJSON, &sampleCount, &windowStart)
	state := baselineState{Samples: []uint64{}}
	if err != nil && err != pgx.ErrNoRows {
		return fmt.Errorf("load outbound volume baseline: %w", err)
	}
	if err == nil {
		_ = json.Unmarshal(stateJSON, &state)
		if event.ObservedAt.Before(windowStart) {
			return nil
		}
	}
	const baselineWindow = 30 * 24 * time.Hour
	resetWindow := err == nil && event.ObservedAt.Sub(windowStart) >= baselineWindow
	if resetWindow {
		state = baselineState{Samples: []uint64{}}
		sampleCount = 0
		windowStart = event.ObservedAt
	}
	if len(state.Samples) > 64 {
		state.Samples = state.Samples[len(state.Samples)-64:]
	}
	if sampleCount >= 10 && len(state.Samples) >= 10 && s.detectionEnabled("network.large_egress_deviation") {
		values := make([]float64, len(state.Samples))
		for index, sample := range state.Samples {
			values[index] = float64(sample)
		}
		sort.Float64s(values)
		median := medianFloat(values)
		deviations := make([]float64, len(values))
		for index, value := range values {
			if value >= median {
				deviations[index] = value - median
			} else {
				deviations[index] = median - value
			}
		}
		sort.Float64s(deviations)
		mad := medianFloat(deviations)
		threshold := median*5 + mad*6
		if threshold < 1<<20 {
			threshold = 1 << 20
		}
		if float64(observedBytes) > threshold {
			_, responder, _ := networkRoles(event)
			metadata := map[string]any{"surface": "network", "subject": responder.IP, "destination_ip": responder.IP, "flow_id": flowID, "baseline_dimension": dimension, "baseline_window_start": windowStart, "baseline_window": baselineWindow.String(), "baseline_sample_count": sampleCount, "baseline_mature": true, "median_bytes": uint64(median), "median_absolute_deviation_bytes": uint64(mad), "threshold_bytes": uint64(threshold), "observed_bytes": observedBytes}
			why := fmt.Sprintf("Asset %s sent %d bytes outbound, exceeding a deterministic threshold of %d bytes derived from %d bounded samples since %s (median %d; median absolute deviation %d). Backups, uploads, updates, and media transfers are common benign explanations.", assetID, observedBytes, uint64(threshold), sampleCount, windowStart.UTC().Format(time.RFC3339), uint64(median), uint64(mad))
			confidence, why := applyCoverageContext(event, 0.79, metadata, why)
			if _, err := upsertDetectionWithMetadata(ctx, tx, "network.large_egress_deviation", "Large outbound-volume deviation", "medium", confidence, assetID, why, "Identify the destination and initiating process, then compare the transfer with backup, update, sync, and operator activity.", event.Evidence, metadata, "network.large_egress_deviation:"+assetID+":"+event.ObservedAt.UTC().Format("2006-01-02"), event.ObservedAt); err != nil {
				return err
			}
		}
	}
	state.Samples = append(state.Samples, observedBytes)
	if len(state.Samples) > 64 {
		state.Samples = state.Samples[len(state.Samples)-64:]
	}
	stateJSON, _ = json.Marshal(state)
	if err == pgx.ErrNoRows {
		_, err = tx.Exec(ctx, `INSERT INTO behavioral_baselines(id,asset_id,dimension,window_start,window_end,sample_count,mature,state) VALUES($1,$2,$3,$4,$4,1,false,$5)`, ids.New(), assetID, dimension, event.ObservedAt, stateJSON)
	} else if resetWindow {
		_, err = tx.Exec(ctx, `UPDATE behavioral_baselines SET window_start=$3,window_end=$3,sample_count=1,mature=false,state=$4,updated_at=now() WHERE asset_id=$1 AND dimension=$2`, assetID, dimension, event.ObservedAt, stateJSON)
	} else {
		_, err = tx.Exec(ctx, `UPDATE behavioral_baselines SET window_end=GREATEST(window_end,$3),sample_count=LEAST(sample_count+1,100000),mature=(sample_count+1)>=10,state=$4,updated_at=now() WHERE asset_id=$1 AND dimension=$2`, assetID, dimension, event.ObservedAt, stateJSON)
	}
	if err != nil {
		return fmt.Errorf("update outbound volume baseline: %w", err)
	}
	return nil
}

func outboundObservationBytes(event contracts.Event) uint64 {
	_, _, originatorBytes, _, directional, err := directionalFlowCounters(event.Metadata)
	if err == nil && directional {
		return originatorBytes
	}
	if strings.EqualFold(metadataString(event.Metadata, "aggregate_direction"), "reverse") {
		return 0
	}
	initiator, _, _ := networkRoles(event)
	if initiator.IP != "" && event.Source.IP != initiator.IP {
		return 0
	}
	return event.Bytes
}

func (s *Store) detectRoleMismatch(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) error {
	if !s.detectionEnabled("asset.role_mismatch") {
		return nil
	}
	_, responder, outbound := networkRoles(event)
	address, err := netip.ParseAddr(responder.IP)
	if !outbound || err != nil || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return nil
	}
	if !map[uint16]bool{22: true, 23: true, 3389: true, 4444: true, 5555: true, 6667: true}[responder.Port] {
		return nil
	}
	var role string
	if err := tx.QueryRow(ctx, `SELECT role FROM assets WHERE id=$1`, assetID).Scan(&role); err != nil {
		return fmt.Errorf("load asset role context: %w", err)
	}
	if !map[string]bool{"printer": true, "television": true, "iot": true, "gaming-console": true}[role] {
		return nil
	}
	metadata := map[string]any{"surface": "network", "subject": responder.IP, "destination_ip": responder.IP, "destination_port": responder.Port, "asset_role": role, "flow_id": flowID, "role_rule_conservative": true}
	why := fmt.Sprintf("Asset %s is explicitly assigned role %s and initiated %s traffic to external management-oriented port %d at %s. The role and port combination is unusual, but vendor support, remote administration, gaming, or operator configuration can explain it.", assetID, role, strings.ToUpper(event.Transport), responder.Port, responder.IP)
	confidence, why := applyCoverageContext(event, 0.76, metadata, why)
	_, err = upsertDetectionWithMetadata(ctx, tx, "asset.role_mismatch", "Behavior conflicts with assigned asset role", "medium", confidence, assetID, why, "Verify the asset role, destination, process or firmware behavior, and operator intent before blocking traffic.", event.Evidence, metadata, fmt.Sprintf("asset.role_mismatch:%s:%d:%s", assetID, responder.Port, stableKey(responder.IP)), event.ObservedAt)
	return err
}

func trimBaselineValues(values map[string]int, maximum int, keep string) map[string]int {
	if len(values) <= maximum {
		return values
	}
	type pair struct {
		value string
		count int
	}
	items := make([]pair, 0, len(values))
	for value, count := range values {
		items = append(items, pair{value, count})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].count == items[j].count {
			return items[i].value < items[j].value
		}
		return items[i].count > items[j].count
	})
	result := make(map[string]int, maximum)
	if _, exists := values[keep]; exists {
		result[keep] = values[keep]
	}
	for _, item := range items {
		if len(result) >= maximum {
			break
		}
		result[item.value] = item.count
	}
	return result
}

func applyCoverageContext(event contracts.Event, confidence float64, metadata map[string]any, why string) (float64, string) {
	mode := contracts.CoverageMode(metadataString(event.Metadata, "sensor_coverage_mode"))
	if !mode.Valid() {
		mode = contracts.CoverageUnknown
	}
	reduction := 0.0
	switch mode {
	case contracts.CoverageHostLocal:
		reduction = 0.12
	case contracts.CoveragePCAPReplay, contracts.CoverageAdapterImport:
		reduction = 0.08
	case contracts.CoverageUnknown:
		reduction = 0.15
	}
	metadata["coverage_mode"] = mode
	metadata["coverage_limited"] = reduction > 0
	metadata["coverage_confidence_reduction"] = reduction
	if reduction > 0 {
		confidence = max(0.1, confidence-reduction)
		why += fmt.Sprintf(" Sensor coverage mode %s limits the observed population, reducing confidence by %.2f.", mode, reduction)
	} else {
		why += fmt.Sprintf(" Sensor coverage mode %s supports this observed-network comparison, though it still does not prove complete visibility.", mode)
	}
	return confidence, why
}

func baselineKeys(values map[string]int, maximum int) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		keys = append(keys, value)
	}
	sort.Strings(keys)
	if len(keys) > maximum {
		keys = keys[:maximum]
	}
	return keys
}

func correlateInvestigation(ctx context.Context, tx pgx.Tx, detectionID, ruleID, title string, confidence float64, assetID, why, recommendation string, evidence []contracts.Evidence, metadata map[string]any, occurredAt time.Time) error {
	title = boundedString(strings.TrimSpace(title), 512)
	if title == "" {
		title = "Investigation"
	}
	correlationMetadata := make(map[string]any, len(metadata)+2)
	for key, value := range metadata {
		correlationMetadata[key] = value
	}
	correlationMetadata["rule_id"] = ruleID
	if assetID != "" {
		correlationMetadata["asset_id"] = assetID
	}
	metadata = correlationMetadata
	components := scoreBreakdown(ruleID, metadata)
	score := 0
	for _, component := range components {
		score += component.Points
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	destination := boundedString(firstNonEmpty(mapString(metadata, "destination_domain"), mapString(metadata, "registrable_domain"), mapString(metadata, "destination_ip"), mapString(metadata, "subject")), 512)
	why = boundedString(strings.TrimSpace(why), 4096)
	if why == "" {
		why = title
	}
	correlationKey := investigationCorrelationKey(ruleID, assetID, destination, metadata, occurredAt)
	// One shared transaction lock covers the initial match and the later
	// evidence-wide score recomputation. Keep the common order advisory lock ->
	// suppression rows -> investigation rows; candidate loops must not reacquire it.
	if err := lockSuppressionCorrelation(ctx, tx); err != nil {
		return err
	}
	suppressed, err := matchSuppression(ctx, tx, ruleID, assetID, destination, metadata, correlationKey, currentPolicyTime(ctx))
	if err != nil {
		return err
	}
	if suppressed {
		components = append(components, contracts.ScoreComponent{Factor: "scoped operator suppression", Points: -100, Reason: "A current scoped suppression matched this evidence"})
		score = 0
	}
	componentsJSON, _ := json.Marshal(components)
	actionsJSON, _ := json.Marshal([]string{recommendation})
	investigationID := ids.New()
	err = tx.QueryRow(ctx, `INSERT INTO investigations(id,title,status,risk_score,confidence,primary_asset_id,primary_destination,first_seen,last_seen,correlation_key,summary,score_breakdown,recommended_actions,suppressed)
		VALUES($1,$2,'open',$3,$4,$5,$6,$7,$7,$8,$9,$10,$11,$12)
		ON CONFLICT(correlation_key) DO UPDATE SET
			first_seen=LEAST(investigations.first_seen,EXCLUDED.first_seen),
			last_seen=GREATEST(investigations.last_seen,EXCLUDED.last_seen),
			occurrence_count=investigations.occurrence_count+1,
			risk_score=investigations.risk_score,
			confidence=GREATEST(investigations.confidence,EXCLUDED.confidence),
			recommended_actions=EXCLUDED.recommended_actions,
			updated_at=now()
		RETURNING id`, investigationID, title, score, confidence, nullString(assetID), destination, occurredAt, correlationKey, why, componentsJSON, actionsJSON, suppressed).Scan(&investigationID)
	if err != nil {
		return fmt.Errorf("correlate investigation: %w", err)
	}
	metadataJSON, _ := json.Marshal(boundedEvidenceMetadata(metadata))
	summary := why
	summary = boundedString(summary, 2048)
	_, err = tx.Exec(ctx, `INSERT INTO investigation_evidence(id,investigation_id,evidence_type,resource_id,detection_id,flow_id,summary,confidence,source,metadata,observed_at)
		VALUES($1,$2,'detection',$3,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`, ids.New(), investigationID, detectionID, nullString(mapString(metadata, "flow_id")), summary, confidence, firstNonEmpty(evidenceSource(evidence), "overwatch-rule"), metadataJSON, occurredAt)
	if err != nil {
		return fmt.Errorf("attach investigation evidence: %w", err)
	}
	if err := recomputeInvestigationScore(ctx, tx, investigationID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO search_entries(resource_type,resource_id,title,subtitle,route,terms,occurred_at) VALUES('investigation',$1,$2,$3,$4,$5,$6)
		ON CONFLICT(resource_type,resource_id) DO UPDATE SET title=EXCLUDED.title,subtitle=EXCLUDED.subtitle,route=EXCLUDED.route,terms=EXCLUDED.terms,occurred_at=GREATEST(search_entries.occurred_at,EXCLUDED.occurred_at)`, investigationID, title, destination, "#investigations?id="+investigationID, boundedSearchTerms(investigationID, title, destination, assetID, ruleID, metadataSearchTerms(metadata)), occurredAt)
	return err
}

type scoredRule struct {
	ruleID   string
	assetID  string
	metadata map[string]any
}

type suppressionResolver func([]suppressionCandidate) (bool, error)

func recomputeInvestigationScore(ctx context.Context, tx pgx.Tx, investigationID string) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (
			d.rule_id,COALESCE(d.asset_id,''),COALESCE(d.metadata->>'destination_ip',''),
			COALESCE(d.metadata->>'registrable_domain',''),COALESCE(d.metadata->>'destination_domain',''),
			COALESCE(d.metadata->>'destination_asn',''),COALESCE(d.metadata->>'ja4',''),COALESCE(d.metadata->>'subject',''))
			d.rule_id,COALESCE(d.asset_id,''),d.metadata
		FROM investigation_evidence e JOIN detections d ON d.id=e.detection_id
		WHERE e.investigation_id=$1 AND e.detection_id IS NOT NULL
		ORDER BY d.rule_id,COALESCE(d.asset_id,''),COALESCE(d.metadata->>'destination_ip',''),
			COALESCE(d.metadata->>'registrable_domain',''),COALESCE(d.metadata->>'destination_domain',''),
			COALESCE(d.metadata->>'destination_asn',''),COALESCE(d.metadata->>'ja4',''),COALESCE(d.metadata->>'subject',''),
			e.observed_at DESC,e.id DESC LIMIT 257`, investigationID)
	if err != nil {
		return fmt.Errorf("load investigation score evidence: %w", err)
	}
	defer rows.Close()
	evidenceRules := make([]scoredRule, 0, 16)
	for rows.Next() {
		var ruleID string
		var assetID string
		var encoded []byte
		if err := rows.Scan(&ruleID, &assetID, &encoded); err != nil {
			return fmt.Errorf("scan investigation score evidence: %w", err)
		}
		metadata := map[string]any{}
		_ = json.Unmarshal(encoded, &metadata)
		evidenceRules = append(evidenceRules, scoredRule{ruleID: ruleID, assetID: assetID, metadata: metadata})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	overflow := len(evidenceRules) > 256
	if overflow {
		evidenceRules = evidenceRules[:256]
	}
	var correlationKey string
	if err := tx.QueryRow(ctx, `SELECT correlation_key FROM investigations WHERE id=$1 FOR UPDATE`, investigationID).Scan(&correlationKey); err != nil {
		return fmt.Errorf("load investigation correlation identity: %w", err)
	}
	at := currentPolicyTime(ctx)
	score, encoded, suppressed, err := calculateInvestigationScore(investigationID, correlationKey, evidenceRules, overflow, func(candidates []suppressionCandidate) (bool, error) {
		return suppressionCandidatesActive(ctx, tx, candidates, at)
	})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE investigations SET risk_score=$2,score_breakdown=$3,status=CASE WHEN suppressed AND NOT $4 THEN 'open' ELSE status END,suppressed=$4,updated_at=now() WHERE id=$1`, investigationID, score, encoded, suppressed); err != nil {
		return fmt.Errorf("persist combined investigation score: %w", err)
	}
	return nil
}

func calculateInvestigationScore(investigationID, correlationKey string, evidenceRules []scoredRule, overflow bool, active suppressionResolver) (int, []byte, bool, error) {
	directSuppressed, err := active([]suppressionCandidate{{scope: "investigation", candidates: []string{investigationID, correlationKey}}})
	if err != nil {
		return 0, nil, false, err
	}
	components := make([]contracts.ScoreComponent, 0, len(evidenceRules)*2+1)
	score := 0
	seenComponents := map[string]bool{}
	seenRules := map[string]bool{}
	suppressedEvidence := 0
	for _, rule := range evidenceRules {
		destination := boundedString(firstNonEmpty(mapString(rule.metadata, "destination_domain"), mapString(rule.metadata, "registrable_domain"), mapString(rule.metadata, "destination_ip"), mapString(rule.metadata, "subject")), 512)
		suppressed, matchErr := active(evidenceSuppressionCandidates(rule.ruleID, rule.assetID, destination, rule.metadata))
		if matchErr != nil {
			return 0, nil, false, matchErr
		}
		if suppressed {
			suppressedEvidence++
			continue
		}
		if seenRules[rule.ruleID] {
			continue
		}
		seenRules[rule.ruleID] = true
		for _, component := range scoreBreakdown(rule.ruleID, rule.metadata) {
			component.Factor = boundedString(component.Factor+" · "+rule.ruleID, 256)
			key := component.Factor + "\x00" + component.Reason
			if seenComponents[key] {
				continue
			}
			seenComponents[key] = true
			components = append(components, component)
			score += component.Points
		}
	}
	suppressed := directSuppressed || (!overflow && len(evidenceRules) > 0 && suppressedEvidence == len(evidenceRules))
	if suppressed {
		components = append(components, contracts.ScoreComponent{Factor: "scoped operator suppression", Points: -100, Reason: "A current scoped suppression matched this investigation"})
		score = 0
	} else if suppressedEvidence > 0 {
		components = append(components, contracts.ScoreComponent{Factor: "scoped operator suppression", Points: 0, Reason: fmt.Sprintf("%d of %d evidence signals were excluded by current scoped suppressions", suppressedEvidence, len(evidenceRules))})
	}
	if overflow {
		components = append(components, contracts.ScoreComponent{Factor: "bounded evidence scoring", Points: 0, Reason: "More than 256 distinct suppression identities were present; priority was computed from a deterministic bounded set and suppression failed open"})
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	encoded, _ := json.Marshal(components)
	return score, encoded, suppressed, nil
}

func scoreBreakdown(ruleID string, metadata map[string]any) []contracts.ScoreComponent {
	components := []contracts.ScoreComponent{}
	add := func(factor string, points int, reason string) {
		components = append(components, contracts.ScoreComponent{Factor: factor, Points: points, Reason: reason})
	}
	switch {
	case ruleID == "suricata.alert":
		add("high-confidence IDS signature", 45, "Suricata signature evidence is directly linked")
	case strings.Contains(ruleID, "beacon"):
		add("strong timing periodicity", 20, "Robust median and deviation thresholds matched")
	case ruleID == "network.new_asn_for_asset":
		add("new external ASN for asset", 10, "Destination ASN was absent from a mature asset baseline")
	case ruleID == "network.rare_destination":
		add("rare destination", 10, "Destination is rare in bounded local history")
	case ruleID == "network.new_remote_port_for_asset":
		add("new remote port", 5, "Remote port was absent from the mature asset baseline")
	case ruleID == "network.suspicious_egress_port":
		add("unusual remote port", 10, "Remote port is uncommon and deserves context")
	case strings.HasPrefix(ruleID, "host."):
		add("host evidence", 20, "Bounded host metadata supports the behavior")
	case ruleID == "network.large_egress_deviation":
		add("large outbound-volume deviation", 15, "Observed bytes exceed the mature deterministic baseline")
	case strings.HasPrefix(ruleID, "tls."):
		add("new or rare JA4", 7, "Fingerprint novelty is context, not application proof")
	case ruleID == "network.watched_country":
		add("watched-country policy context", 5, "Approximate local GeoIP matched operator policy; this is informational")
	default:
		add("explainable behavioral signal", 10, "A deterministic Overwatch rule matched")
	}
	if metadataBool(metadata, "destination_novel") {
		add("destination novelty", 10, "A mature asset baseline did not contain the destination context")
	}
	if metadataBool(metadata, "suricata_evidence") {
		add("linked IDS evidence", 45, "A Suricata signature is linked to the same observed flow")
	}
	if processPath := mapString(metadata, "process_path"); processPath != "" {
		add("bounded process attribution", 20, "Host evidence attributes the connection to "+boundedString(processPath, 256))
	}
	if provider := mapString(metadata, "cloud_provider"); provider != "" {
		add("known cloud infrastructure", -15, provider+" network context reduces, but does not eliminate, concern")
	}
	return components
}

func investigationCorrelationKey(ruleID, assetID, destination string, metadata map[string]any, occurredAt time.Time) string {
	if communityID := mapString(metadata, "community_id"); communityID != "" {
		sensorID := firstNonEmpty(mapString(metadata, "sensor_id"), "unknown-sensor")
		assetContext := firstNonEmpty(assetID, mapString(metadata, "affected_ip"), mapString(metadata, "destination_ip"), "unknown-asset")
		return boundedString("community:"+sensorID+":"+assetContext+":"+communityID+":"+ruleFamily(ruleID)+":"+occurredAt.UTC().Truncate(6*time.Hour).Format("20060102T15"), 512)
	}
	if ja4 := mapString(metadata, "ja4"); ja4 != "" {
		return boundedString("ja4:"+assetID+":"+ja4+":"+occurredAt.UTC().Truncate(24*time.Hour).Format("20060102"), 512)
	}
	return boundedString(strings.Join([]string{"asset", assetID, "destination", destination, "family", ruleFamily(ruleID), "window", occurredAt.UTC().Truncate(6 * time.Hour).Format("20060102T15")}, ":"), 512)
}

func ruleFamily(ruleID string) string {
	switch ruleID {
	case "network.new_domain_for_asset", "network.new_asn_for_asset", "network.new_remote_port_for_asset", "network.rare_destination", "network.large_egress_deviation", "network.new_protocol_for_asset", "network.unusual_time_of_day", "network.encrypted_dns_observed", "network.beacon_pattern", "network.suspicious_egress_port", "network.destination_fanout", "network.dns_tunnel_pattern", "network.nxdomain_burst", "network.watched_country", "asset.role_mismatch", "tls.new_fingerprint_for_asset", "tls.rare_fingerprint", "tls.fingerprint_changed", "suricata.alert":
		return "network.behavior"
	case "network.gateway_mac_changed", "network.new_dhcp_server", "network.dns_server_changed", "network.arp_conflict", "network.new_ipv6_router_advertisement":
		return "network.infrastructure"
	}
	parts := strings.SplitN(ruleID, ".", 2)
	if len(parts) == 2 {
		return parts[0]
	}
	return ruleID
}

type suppressionCandidate struct {
	scope      string
	candidates []string
}

func evidenceSuppressionCandidates(ruleID, assetID, destination string, metadata map[string]any) []suppressionCandidate {
	return []suppressionCandidate{
		{scope: "asset-rule", candidates: []string{assetID + "|" + ruleID}},
		{scope: "asset-destination", candidates: assetDestinationSuppressionCandidates(assetID, destination, metadata)},
		{scope: "rule", candidates: []string{ruleID}},
		{scope: "asset", candidates: []string{assetID}},
		{scope: "destination-ip", candidates: []string{firstNonEmpty(mapString(metadata, "destination_ip"), destination)}},
		{scope: "registrable-domain", candidates: []string{firstNonEmpty(mapString(metadata, "registrable_domain"), mapString(metadata, "destination_domain"))}},
		{scope: "asn", candidates: []string{fmt.Sprint(metadata["destination_asn"])}},
		{scope: "ja4", candidates: []string{mapString(metadata, "ja4")}},
	}
}

func assetDestinationSuppressionCandidates(assetID, destination string, metadata map[string]any) []string {
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return nil
	}
	values := []string{
		canonicalSuppressionDestination(destination),
		canonicalIPAddress(mapString(metadata, "destination_ip")),
		normalizeDomain(mapString(metadata, "destination_domain")),
		normalizeDomain(mapString(metadata, "registrable_domain")),
		canonicalSuppressionDestination(mapString(metadata, "subject")),
	}
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		candidate := assetID + "|" + value
		if value == "" || len(candidate) > 1024 || seen[candidate] {
			continue
		}
		seen[candidate] = true
		result = append(result, candidate)
	}
	return result
}

func canonicalSuppressionDestination(value string) string {
	value = strings.TrimSpace(value)
	if domain := normalizeDomain(value); domain != "" {
		return domain
	}
	return canonicalIPAddress(value)
}

func matchSuppression(ctx context.Context, tx pgx.Tx, ruleID, assetID, destination string, metadata map[string]any, investigationKey string, at time.Time) (bool, error) {
	investigationValues := []string{investigationKey}
	var existingInvestigationID string
	err := tx.QueryRow(ctx, `SELECT id FROM investigations WHERE correlation_key=$1`, investigationKey).Scan(&existingInvestigationID)
	if err != nil && err != pgx.ErrNoRows {
		return false, fmt.Errorf("resolve investigation suppression identity: %w", err)
	}
	if existingInvestigationID != "" {
		investigationValues = append(investigationValues, existingInvestigationID)
	}
	values := append([]suppressionCandidate{{scope: "investigation", candidates: investigationValues}}, evidenceSuppressionCandidates(ruleID, assetID, destination, metadata)...)
	matched := false
	for _, scoped := range values {
		for _, value := range scoped.candidates {
			if value == "" || value == "<nil>" || value == "0" {
				continue
			}
			command, err := tx.Exec(ctx, `UPDATE suppressions SET last_matched_at=$3,match_count=match_count+1
				WHERE enabled AND scope=$1 AND match_value=$2 AND (expires_at IS NULL OR expires_at>$3)`, scoped.scope, value, at)
			if err != nil {
				return false, fmt.Errorf("match suppression: %w", err)
			}
			matched = matched || command.RowsAffected() > 0
		}
	}
	return matched, nil
}

func suppressionCandidatesActive(ctx context.Context, tx pgx.Tx, values []suppressionCandidate, at time.Time) (bool, error) {
	for _, scoped := range values {
		for _, value := range scoped.candidates {
			if value == "" || value == "<nil>" || value == "0" {
				continue
			}
			var matched bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM suppressions WHERE enabled AND scope=$1 AND match_value=$2 AND (expires_at IS NULL OR expires_at>$3))`, scoped.scope, value, at).Scan(&matched); err != nil {
				return false, fmt.Errorf("evaluate suppression: %w", err)
			}
			if matched {
				return true, nil
			}
		}
	}
	return false, nil
}

func boundedEvidenceMetadata(source map[string]any) map[string]any {
	result := make(map[string]any, min(len(source), 64))
	count := 0
	for key, value := range source {
		if count >= 64 || len(key) > 128 {
			continue
		}
		switch typed := value.(type) {
		case string:
			result[key] = boundedString(typed, 2048)
		case bool, float64, int, int64, uint64, json.Number:
			result[key] = typed
		case []string:
			if len(typed) > 32 {
				typed = typed[:32]
			}
			result[key] = typed
		case []any:
			if len(typed) > 32 {
				typed = typed[:32]
			}
			result[key] = typed
		}
		count++
	}
	return result
}

func metadataInt64(metadata map[string]any, key string) int64 {
	switch value := metadata[key].(type) {
	case int64:
		return value
	case int:
		return int64(value)
	case uint64:
		if value <= 1<<63-1 {
			return int64(value)
		}
	case float64:
		return int64(value)
	case json.Number:
		parsed, _ := value.Int64()
		return parsed
	}
	return 0
}

func nullablePositiveInt64(value int64) any {
	if value > 0 {
		return value
	}
	return nil
}
func nullablePositiveInt(value int) any {
	if value > 0 {
		return value
	}
	return nil
}
func nullableNonnegativeInt(value int) any {
	if value >= 0 {
		return value
	}
	return nil
}
func boundedString(value string, maximum int) string {
	if maximum <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) > maximum {
		return string(runes[:maximum])
	}
	return value
}
func endpointLabel(endpoint contracts.Endpoint) string {
	return firstNonEmpty(endpoint.Hostname, endpoint.IP, endpoint.MAC, "unknown endpoint")
}
func evidenceSource(evidence []contracts.Evidence) string {
	if len(evidence) > 0 {
		return boundedString(evidence[0].Source, 128)
	}
	return ""
}
func validJA4(value string) bool {
	if len(value) < 8 || len(value) > 192 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}
func ja4SeenForAsset(ctx context.Context, tx pgx.Tx, assetID, ja4 string, at time.Time) bool {
	var first time.Time
	err := tx.QueryRow(ctx, `SELECT first_seen FROM ja4_observations WHERE asset_id=$1 AND ja4=$2 ORDER BY first_seen LIMIT 1`, assetID, ja4).Scan(&first)
	return err == nil && first.Before(at)
}
