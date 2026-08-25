package postgres

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

const (
	infrastructureBaselineWindow = 30 * 24 * time.Hour
	infrastructureObservationCap = 5000
)

type infrastructureSignal struct {
	metadataKey    string
	ruleID         string
	title          string
	severity       string
	confidence     float64
	recommendation string
}

func (s *Store) ingestInfrastructureIntelligence(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) (string, error) {
	lastAlertID := ""
	signals := []infrastructureSignal{
		{metadataKey: "dhcp_server_ip", ruleID: "network.new_dhcp_server", title: "New DHCP server observed", severity: "high", confidence: 0.93, recommendation: "Confirm the DHCP server address and MAC against the router configuration, then check for accidental tethering, lab services, or a rogue DHCP process."},
		{metadataKey: "dns_server_ip", ruleID: "network.dns_server_changed", title: "DNS server changed", severity: "medium", confidence: 0.84, recommendation: "Confirm the resolver against DHCP, VPN, encrypted-DNS, and operator configuration before treating the change as hostile."},
		{metadataKey: "ipv6_router_identity", ruleID: "network.new_ipv6_router_advertisement", title: "New IPv6 router advertisement", severity: "medium", confidence: 0.87, recommendation: "Validate the advertising router address and MAC, then inspect router preferences, prefixes, and recent network changes."},
	}
	for _, signal := range signals {
		value := strings.TrimSpace(metadataString(event.Metadata, signal.metadataKey))
		if value == "" || !s.detectionEnabled(signal.ruleID) {
			continue
		}
		prior, samples, err := priorInfrastructureValues(ctx, tx, event.SensorID, event.EventID, signal.metadataKey, event.ObservedAt)
		if err != nil {
			return "", err
		}
		if samples < 3 || prior[value] > 0 {
			continue
		}
		priorValues := make([]string, 0, len(prior))
		for priorValue := range prior {
			priorValues = append(priorValues, priorValue)
		}
		sort.Strings(priorValues)
		if len(priorValues) > 12 {
			priorValues = priorValues[:12]
		}
		coverageMode := "unknown"
		_ = tx.QueryRow(ctx, `SELECT coverage_mode FROM sensors WHERE id=$1`, event.SensorID).Scan(&coverageMode)
		confidence := signal.confidence
		if coverageMode == "host-local" || coverageMode == "unknown" {
			confidence -= 0.08
		}
		why := fmt.Sprintf("Sensor %s observed %s value %q after %d bounded observations in the prior %s. Previously observed values were %s. The baseline is mature for change detection, but legitimate router, VPN, DHCP, or lab reconfiguration can explain the change. Coverage mode %s limits the conclusion to traffic visible at this sensor.", event.SensorID, strings.ReplaceAll(signal.metadataKey, "_", " "), value, samples, infrastructureBaselineWindow, strings.Join(priorValues, ", "), coverageMode)
		metadata := map[string]any{
			"surface": "network", "subject": value, "flow_id": flowID, "sensor_id": event.SensorID,
			"baseline_dimension": signal.metadataKey, "baseline_window": infrastructureBaselineWindow.String(),
			"baseline_sample_count": samples, "baseline_mature": true, "prior_values": priorValues,
			"new_value": value, "coverage_mode": coverageMode,
		}
		alertID, err := upsertDetectionWithMetadata(ctx, tx, signal.ruleID, signal.title, signal.severity, confidence, assetID, why, signal.recommendation, event.Evidence, metadata, signal.ruleID+":"+event.SensorID+":"+stableKey(value), event.ObservedAt)
		if err != nil {
			return "", err
		}
		lastAlertID = alertID
	}

	if s.detectionEnabled("network.encrypted_dns_observed") && encryptedDNSObserved(event) {
		_, responder, _ := networkRoles(event)
		protocol := strings.ToLower(firstNonEmpty(metadataString(event.Metadata, "application_protocol"), metadataString(event.Metadata, "app_proto")))
		if protocol == "" {
			protocol = fmt.Sprintf("%s/%d", strings.ToLower(event.Transport), responder.Port)
		}
		why := fmt.Sprintf("Encrypted DNS-compatible transport %s was observed from %s to %s:%d. Encryption reduces hostname classification coverage; this is informational context and is not evidence of malicious activity.", protocol, event.Source.IP, responder.IP, responder.Port)
		metadata := map[string]any{"surface": "network", "subject": responder.IP, "destination_ip": responder.IP, "flow_id": flowID, "encrypted_dns": true, "application_protocol": protocol}
		alertID, err := upsertDetectionWithMetadata(ctx, tx, "network.encrypted_dns_observed", "Encrypted DNS observed", "informational", 0.86, assetID, why, "Confirm whether the resolver and client policy are expected; use endpoint or resolver logs when domain visibility is required.", event.Evidence, metadata, "network.encrypted_dns_observed:"+event.SensorID+":"+event.Source.IP+":"+responder.IP, event.ObservedAt)
		if err != nil {
			return "", err
		}
		lastAlertID = alertID
	}
	return lastAlertID, nil
}

func priorInfrastructureValues(ctx context.Context, tx pgx.Tx, sensorID, eventID, metadataKey string, at time.Time) (map[string]int, int, error) {
	rows, err := tx.Query(ctx, `WITH recent AS (
		SELECT metadata FROM observations
		WHERE sensor_id=$1 AND event_id<>$2 AND observed_at BETWEEN $3::timestamptz-interval '30 days' AND $3
		ORDER BY observed_at DESC LIMIT $4
	), values AS (
		SELECT metadata->>$5::text AS value FROM recent
	)
	SELECT value,count(*) FROM values WHERE COALESCE(value,'')<>'' GROUP BY value ORDER BY count(*) DESC,value LIMIT 32`, sensorID, eventID, at, infrastructureObservationCap, metadataKey)
	if err != nil {
		return nil, 0, fmt.Errorf("query %s infrastructure baseline: %w", metadataKey, err)
	}
	defer rows.Close()
	values := map[string]int{}
	total := 0
	for rows.Next() {
		var value string
		var count int
		if err := rows.Scan(&value, &count); err != nil {
			return nil, 0, fmt.Errorf("scan %s infrastructure baseline: %w", metadataKey, err)
		}
		values[value] = count
		total += count
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return values, total, nil
}

func encryptedDNSObserved(event contracts.Event) bool {
	_, responder, outbound := networkRoles(event)
	if !outbound {
		return false
	}
	protocol := strings.ToLower(firstNonEmpty(metadataString(event.Metadata, "application_protocol"), metadataString(event.Metadata, "app_proto")))
	switch protocol {
	case "dot", "doq", "doh", "dns-over-tls", "dns-over-quic", "dns-over-https":
		return true
	}
	return responder.Port == 853
}
