package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/isaiahneal/overwatch/internal/enrichment"
	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

// sharedDestinationAttributionQuery probes the ordered domain ranges on either
// side of the current domain. Keeping the dynamic exclusion out of a <> filter
// lets PostgreSQL terminate both index probes without walking a high-volume
// same-domain equivalence class.
const sharedDestinationAttributionQuery = `SELECT
	EXISTS (
		SELECT 1 FROM domain_attribution_evidence
		WHERE sensor_id=$1 AND resolved_ip=$2 AND normalized_domain <> '' AND normalized_domain < $3
		AND flow_time BETWEEN $4::timestamptz-interval '24 hours' AND $4
		LIMIT 1
	)
	OR EXISTS (
		SELECT 1 FROM domain_attribution_evidence
		WHERE sensor_id=$1 AND resolved_ip=$2 AND normalized_domain <> '' AND normalized_domain > $3
		AND flow_time BETWEEN $4::timestamptz-interval '24 hours' AND $4
		LIMIT 1
	)`

func (s *Store) ingestDomainEvidence(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string, localEnrichment localFlowEnrichment) error {
	type attribution struct {
		address, domain, source, basis string
		confidence                     float64
		resolutionTime                 *time.Time
		ttl                            *int
		expiresAt                      *time.Time
		selected                       bool
	}
	// Bidirectional native aggregates carry protocol facts on both emitted
	// directions. Prefer the preserved initiator so a DNS answer emitted in the
	// resolver-to-client direction is not attributed to the resolver itself.
	initiator, responder, _ := networkRoles(event)
	if metadataString(event.Metadata, "aggregate_direction") != "" && canonicalIPAddress(event.Source.IP) != canonicalIPAddress(initiator.IP) {
		return nil
	}
	rolesReliable := networkRolesReliable(event)
	clientIP := ""
	if rolesReliable {
		clientIP = initiator.IP
	}
	serverAddress := responder.IP
	serverHostname := responder.Hostname
	record := func(candidate attribution) error {
		address, domain, source, confidence := strings.TrimSpace(candidate.address), normalizeDomain(candidate.domain), candidate.source, candidate.confidence
		address = strings.TrimSpace(address)
		if net.ParseIP(address) == nil || domain == "" {
			return nil
		}
		_, err := tx.Exec(ctx, `INSERT INTO domain_resolutions(id,sensor_id,address,domain,source,confidence,first_seen,last_seen)
			VALUES($1,$2,$3,$4,$5,$6,$7,$7)
			ON CONFLICT(sensor_id,address,domain,source) DO UPDATE SET last_seen=GREATEST(domain_resolutions.last_seen,EXCLUDED.last_seen),confidence=GREATEST(domain_resolutions.confidence,EXCLUDED.confidence)`, ids.New(), event.SensorID, address, domain, source, confidence, event.ObservedAt)
		if err != nil {
			return fmt.Errorf("upsert domain resolution: %w", err)
		}
		publicSuffix, registrable, subdomain := "", "", ""
		managedPSLActivation := int64(0)
		if localEnrichment.activationCurrent {
			publicSuffix, registrable, subdomain = s.domainParts(domain)
			managedPSLActivation = localEnrichment.activationOrder
		}
		shared := false
		if candidate.basis == "" {
			candidate.basis = "Hostname supplied by bounded adapter metadata"
		}
		_, err = tx.Exec(ctx, `INSERT INTO domain_attribution_evidence(id,event_id,flow_id,asset_id,sensor_id,client_ip,observed_domain,normalized_domain,public_suffix,registrable_domain,subdomain,resolved_ip,resolution_time,ttl_seconds,expires_at,flow_time,attribution_source,confidence,basis,selected,shared_destination,managed_psl_activation)
			VALUES($1,$2,$3,$4,$5,$6,$7,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
			ON CONFLICT(event_id,resolved_ip,normalized_domain,attribution_source) DO UPDATE SET
				confidence=GREATEST(domain_attribution_evidence.confidence,EXCLUDED.confidence),
				selected=domain_attribution_evidence.selected OR EXCLUDED.selected,
				flow_id=COALESCE(domain_attribution_evidence.flow_id,EXCLUDED.flow_id),
				asset_id=COALESCE(domain_attribution_evidence.asset_id,EXCLUDED.asset_id),
				shared_destination=domain_attribution_evidence.shared_destination OR EXCLUDED.shared_destination,
				public_suffix=CASE WHEN $22 AND domain_attribution_evidence.managed_psl_activation<=EXCLUDED.managed_psl_activation THEN EXCLUDED.public_suffix ELSE domain_attribution_evidence.public_suffix END,
				registrable_domain=CASE WHEN $22 AND domain_attribution_evidence.managed_psl_activation<=EXCLUDED.managed_psl_activation THEN EXCLUDED.registrable_domain ELSE domain_attribution_evidence.registrable_domain END,
				subdomain=CASE WHEN $22 AND domain_attribution_evidence.managed_psl_activation<=EXCLUDED.managed_psl_activation THEN EXCLUDED.subdomain ELSE domain_attribution_evidence.subdomain END,
				managed_psl_activation=CASE WHEN $22 AND domain_attribution_evidence.managed_psl_activation<=EXCLUDED.managed_psl_activation THEN EXCLUDED.managed_psl_activation ELSE domain_attribution_evidence.managed_psl_activation END`, ids.New(), event.EventID, nullString(flowID), nullString(assetID), event.SensorID, nullString(clientIP), domain, publicSuffix, registrable, subdomain, address, candidate.resolutionTime, candidate.ttl, candidate.expiresAt, event.ObservedAt, source, confidence, candidate.basis, candidate.selected, shared, managedPSLActivation, localEnrichment.activationCurrent)
		if err != nil {
			return fmt.Errorf("insert domain attribution evidence: %w", err)
		}
		if flowID != "" {
			if err := tx.QueryRow(ctx, sharedDestinationAttributionQuery, event.SensorID, address, domain, event.ObservedAt).Scan(&shared); err != nil {
				return fmt.Errorf("classify shared destination attribution: %w", err)
			}
		}
		if shared {
			if _, err = tx.Exec(ctx, `UPDATE domain_attribution_evidence SET shared_destination=true WHERE id IN (
				SELECT id FROM domain_attribution_evidence WHERE sensor_id=$1 AND resolved_ip=$2
				AND flow_time BETWEEN $3::timestamptz-interval '24 hours' AND $3 ORDER BY flow_time DESC,id DESC LIMIT 1000
			)`, event.SensorID, address, event.ObservedAt); err != nil {
				return fmt.Errorf("mark shared destination attribution: %w", err)
			}
		}
		return nil
	}
	if err := record(attribution{address: event.Source.IP, domain: event.Source.Hostname, source: valueOr(event.Observation, "endpoint"), confidence: 0.72, basis: "Endpoint hostname observed by the event source"}); err != nil {
		return err
	}
	if err := record(attribution{address: serverAddress, domain: serverHostname, source: valueOr(event.Observation, "endpoint"), confidence: 0.72, basis: "Responder hostname supplied with the flow", selected: serverHostname != ""}); err != nil {
		return err
	}
	tlsName := firstNonEmpty(metadataString(event.Metadata, "tls_server_name"), metadataString(event.Metadata, "quic_server_name"))
	if err := record(attribution{address: serverAddress, domain: tlsName, source: "tls-or-quic-server-name", confidence: 0.99, basis: "Exact TLS or QUIC server name observed on this flow", selected: tlsName != ""}); err != nil {
		return err
	}
	adapterName := metadataString(event.Metadata, "server_name")
	if err := record(attribution{address: serverAddress, domain: adapterName, source: "adapter-server-name", confidence: 0.86, basis: "Protocol hostname supplied by the adapter", selected: tlsName == "" && adapterName != ""}); err != nil {
		return err
	}
	for _, resolution := range metadataObjects(event.Metadata, "dns_resolutions") {
		if !rolesReliable {
			continue
		}
		ttlValue, ttlPresent := mapIntPresent(resolution, "ttl")
		if !ttlPresent {
			ttlValue = 300
		}
		if ttlValue < 0 {
			ttlValue = 0
		}
		if ttlValue > 604800 {
			ttlValue = 604800
		}
		resolutionTime := event.ObservedAt
		expiresAt := resolutionTime.Add(time.Duration(ttlValue) * time.Second)
		address := mapString(resolution, "address")
		if err := record(attribution{address: address, domain: firstNonEmpty(mapString(resolution, "domain"), metadataString(event.Metadata, "dns_question")), source: "client-scoped-dns", confidence: 0.9, basis: "DNS answer observed for this client and bounded by its TTL", resolutionTime: &resolutionTime, ttl: &ttlValue, expiresAt: &expiresAt, selected: flowID != "" && address == serverAddress && tlsName == "" && adapterName == ""}); err != nil {
			return err
		}
	}
	// When the flow itself has no exact hostname, copy only unexpired DNS
	// evidence for the same client/asset. Evidence from another LAN client is
	// never eligible even when both domains share a CDN address.
	if rolesReliable && flowID != "" && serverAddress != "" && tlsName == "" && adapterName == "" && serverHostname == "" {
		rows, err := tx.Query(ctx, `SELECT normalized_domain,resolution_time,ttl_seconds,expires_at,confidence FROM (
			SELECT DISTINCT ON (normalized_domain) normalized_domain,resolution_time,ttl_seconds,expires_at,confidence,flow_time,id
			FROM domain_attribution_evidence
			WHERE sensor_id=$1 AND client_ip=$2 AND resolved_ip=$3
			AND ($4='' OR asset_id=$4) AND resolution_time IS NOT NULL AND expires_at >= $5 AND resolution_time <= $5
			ORDER BY normalized_domain,confidence DESC,resolution_time DESC,flow_time DESC,id DESC
		) distinct_domains ORDER BY confidence DESC,resolution_time DESC,flow_time DESC,id DESC LIMIT 8`, event.SensorID, nullString(clientIP), serverAddress, assetID, event.ObservedAt)
		if err != nil {
			return fmt.Errorf("select client-scoped DNS attribution: %w", err)
		}
		var candidates []attribution
		for rows.Next() {
			var candidate attribution
			if err := rows.Scan(&candidate.domain, &candidate.resolutionTime, &candidate.ttl, &candidate.expiresAt, &candidate.confidence); err != nil {
				rows.Close()
				return fmt.Errorf("scan client-scoped DNS attribution: %w", err)
			}
			candidate.address, candidate.source = serverAddress, "client-scoped-dns"
			candidate.basis = "Same client resolved this address within the DNS TTL before the flow"
			candidates = append(candidates, candidate)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for index := range candidates {
			candidates[index].selected = len(candidates) == 1 && index == 0
			if err := record(candidates[index]); err != nil {
				return err
			}
		}
	}
	if flowID != "" && serverAddress != "" {
		if _, err := tx.Exec(ctx, `WITH decision AS (
				SELECT bool_or(attribution_source<>'client-scoped-dns') AS direct,
					count(DISTINCT normalized_domain) FILTER (WHERE attribution_source='client-scoped-dns') AS dns_domains
				FROM domain_attribution_evidence WHERE flow_id=$1 AND resolved_ip=$2
			), winner AS (
				SELECT id FROM domain_attribution_evidence,decision WHERE flow_id=$1 AND resolved_ip=$2
				AND (attribution_source<>'client-scoped-dns' OR (NOT direct AND dns_domains=1))
				ORDER BY CASE attribution_source
					WHEN 'tls-or-quic-server-name' THEN 4
					WHEN 'adapter-server-name' THEN 3
					WHEN 'client-scoped-dns' THEN 1
					ELSE 2
				END DESC,flow_time DESC,confidence DESC,resolution_time DESC NULLS LAST,id DESC LIMIT 1
			)
			UPDATE domain_attribution_evidence candidate SET selected=COALESCE(candidate.id=(SELECT id FROM winner),false)
			WHERE candidate.flow_id=$1 AND candidate.resolved_ip=$2`, flowID, serverAddress); err != nil {
			return fmt.Errorf("select strongest flow-domain attribution: %w", err)
		}
		var selectedDomains string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(string_agg(normalized_domain,' ' ORDER BY confidence DESC,flow_time DESC),'') FROM (
			SELECT normalized_domain,confidence,flow_time FROM domain_attribution_evidence WHERE flow_id=$1 AND selected ORDER BY confidence DESC,flow_time DESC,id DESC LIMIT 8
		) bounded`, flowID).Scan(&selectedDomains); err != nil {
			return fmt.Errorf("index selected flow-domain attribution: %w", err)
		}
		if selectedDomains != "" {
			if _, err := tx.Exec(ctx, `UPDATE search_entries SET terms=left(terms||' '||$2,8192) WHERE resource_type='flow' AND resource_id=$1`, flowID, selectedDomains); err != nil {
				return fmt.Errorf("update flow domain search index: %w", err)
			}
		}
	}
	query := normalizeDomain(metadataString(event.Metadata, "dns_question"))
	if query == "" {
		return nil
	}
	queryType := firstNonEmpty(metadataString(event.Metadata, "dns_question_type"), "unknown")
	responseCode := metadataString(event.Metadata, "dns_response_code")
	_, err := tx.Exec(ctx, `INSERT INTO dns_observations(id,asset_id,event_id,query_name,query_type,response_code,observed_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, ids.New(), nullString(assetID), event.EventID, query, queryType, nullString(responseCode), event.ObservedAt)
	if err != nil {
		return fmt.Errorf("insert DNS observation: %w", err)
	}
	return nil
}

func (s *Store) domainParts(domain string) (suffix, registrable, subdomain string) {
	domain = normalizeDomain(domain)
	if domain == "" {
		return "", "", ""
	}
	s.localEnrichmentMu.RLock()
	database := s.publicSuffix
	normalized, err := enrichment.NormalizeDomainWithSuffixes(domain, database)
	s.localEnrichmentMu.RUnlock()
	if err != nil {
		if errors.Is(err, enrichment.ErrDomainIsPublicSuffix) {
			return normalized.PublicSuffix, "", ""
		}
		return "", domain, ""
	}
	return normalized.PublicSuffix, normalized.RegistrableDomain, normalized.Subdomain
}

// domainParts retains the embedded PSL behavior only for compatibility with
// historical baseline and detection keys created before managed PSL reloads.
// Current runtime attribution uses the Store receiver above.
func domainParts(domain string) (suffix, registrable, subdomain string) {
	domain = normalizeDomain(domain)
	if domain == "" {
		return "", "", ""
	}
	normalized, err := enrichment.NormalizeDomain(domain)
	if err != nil {
		if errors.Is(err, enrichment.ErrDomainIsPublicSuffix) {
			return normalized.PublicSuffix, "", ""
		}
		return "", domain, ""
	}
	return normalized.PublicSuffix, normalized.RegistrableDomain, normalized.Subdomain
}

func mapInt(values map[string]any, key string) int {
	value, _ := mapIntPresent(values, key)
	return value
}

func mapIntPresent(values map[string]any, key string) (int, bool) {
	switch value := values[key].(type) {
	case int:
		return value, true
	case int64:
		if value > int64(math.MaxInt) || value < int64(math.MinInt) {
			return 0, false
		}
		return int(value), true
	case float64:
		if math.Trunc(value) != value || value > float64(math.MaxInt) || value < float64(math.MinInt) {
			return 0, false
		}
		return int(value), true
	case json.Number:
		parsed, err := value.Int64()
		if err != nil || parsed > int64(math.MaxInt) || parsed < int64(math.MinInt) {
			return 0, false
		}
		return int(parsed), true
	default:
		return 0, false
	}
}

func (s *Store) ingestHostIntelligence(ctx context.Context, tx pgx.Tx, event contracts.Event) (string, error) {
	host := event.Host
	if host == nil {
		return "", nil
	}
	if host.Type == "coverage" {
		coverage, _ := json.Marshal(host.Coverage)
		state := host.Subject
		if state != "running" && state != "partial" && state != "unavailable" && state != "stopped" {
			state = "partial"
		}
		_, err := tx.Exec(ctx, `UPDATE sensors SET host_monitor_state=$2,last_host_scan=$3,host_processes_inspected=$4,host_files_inspected=$5,host_memory_regions_inspected=$6,host_coverage=$7,updated_at=now() WHERE id=$1`, event.SensorID, state, event.ObservedAt, host.ProcessesSeen, host.FilesSeen, host.MemoryRegions, coverage)
		if err != nil {
			return "", fmt.Errorf("update host intelligence coverage: %w", err)
		}
		return "", nil
	}
	lastAlertID := ""
	seenRules := map[string]bool{}
	for _, indicator := range host.Indicators {
		risk, ok := hostRiskForIndicator(indicator)
		if !ok || seenRules[risk.ruleID] || !s.detectionEnabled(risk.ruleID) {
			continue
		}
		seenRules[risk.ruleID] = true
		why := fmt.Sprintf("%s observed %s on %s. This behavior can support %s, but the signal does not attribute an actor or prove malicious intent.", event.SensorID, humanIndicator(indicator), host.Subject, risk.lens)
		metadata := map[string]any{"analyst": "Maxine", "surface": "host", "threat_lens": risk.lens, "subject": host.Subject, "indicators": host.Indicators, "pid": host.PID, "uid": host.UID, "sensor_id": event.SensorID}
		dedupKey := risk.ruleID + ":" + event.SensorID + ":" + stableKey(host.Subject)
		alertID, err := upsertDetectionWithMetadata(ctx, tx, risk.ruleID, risk.title, risk.severity, risk.confidence, "", why, risk.recommendation, event.Evidence, metadata, dedupKey, event.ObservedAt)
		if err != nil {
			return "", err
		}
		lastAlertID = alertID
	}
	return lastAlertID, nil
}

type hostRisk struct {
	ruleID, title, severity, lens, recommendation string
	confidence                                    float64
}

func hostRiskForIndicator(indicator string) (hostRisk, bool) {
	switch indicator {
	case "privileged-user-writable-exec", "setid-executable", "privilege-baseline-drift":
		return hostRisk{"host.privilege_mismatch", "Unexpected privileged execution", "high", "privilege abuse", "Verify the executable owner and signature, inspect its parent process, and compare the privilege requirement with the service baseline before containment.", 0.93}, true
	case "temporary-path-execution", "hidden-executable", "system-binary-name-mismatch", "deleted-executable", "world-writable-executable", "temporary-path-executable", "hidden-executable-file", "temporary-file-change":
		return hostRisk{"host.suspicious_executable", "Executable in an unusual host location", "medium", "defense evasion or tool staging", "Verify the path, hash, code signature, creator process, and first-seen time. Isolate only if the surrounding evidence supports it.", 0.84}, true
	case "persistence-change":
		return hostRisk{"host.persistence_change", "Persistence location changed", "high", "persistence", "Review the new or modified launch item, scheduled task, or service definition and validate its signer, owner, target executable, and change provenance.", 0.82}, true
	case "writable-executable-memory", "deleted-executable-mapping":
		return hostRisk{"host.memory_anomaly", "Suspicious executable memory mapping", "high", "in-memory execution or process injection", "Capture volatile evidence, inspect the owning process and loaded modules, and validate the executable before terminating it.", 0.91}, true
	default:
		return hostRisk{}, false
	}
}

func (s *Store) ingestNetworkIntelligence(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) (string, error) {
	if event.Kind != contracts.EventNetworkObservation || event.Source.IP == "" {
		return "", nil
	}
	if metadataString(event.Metadata, "aggregate_direction") != "" {
		initiator, _, _ := networkRoles(event)
		if canonicalIPAddress(event.Source.IP) != canonicalIPAddress(initiator.IP) {
			return "", nil
		}
	}
	lastAlertID, err := s.ingestInfrastructureIntelligence(ctx, tx, event, assetID, flowID)
	if err != nil {
		return "", err
	}
	emitWithMetadata := func(ruleID, title, severity string, confidence float64, lens, why, recommendation, subject, dedup string, evidence []contracts.Evidence, details map[string]any) error {
		if !s.detectionEnabled(ruleID) {
			return nil
		}
		metadata := map[string]any{"analyst": "Maxine", "surface": "network", "threat_lens": lens, "subject": subject, "flow_id": flowID, "sensor_id": event.SensorID}
		for key, value := range details {
			metadata[key] = value
		}
		confidence, why = applyCoverageContext(event, confidence, metadata, why)
		alertID, err := upsertDetectionWithMetadata(ctx, tx, ruleID, title, severity, confidence, assetID, why, recommendation, evidence, metadata, dedup, event.ObservedAt)
		if err == nil {
			lastAlertID = alertID
		}
		return err
	}
	emit := func(ruleID, title, severity string, confidence float64, lens, why, recommendation, subject, dedup string, evidence []contracts.Evidence) error {
		return emitWithMetadata(ruleID, title, severity, confidence, lens, why, recommendation, subject, dedup, evidence, nil)
	}

	initiator, responder, outbound := networkRoles(event)
	if outbound && s.geo != nil {
		location := s.geo.Resolve(responder.IP)
		if location.DatabaseAvailable && location.CountryCode != "" && s.countryWatched(location.CountryCode) {
			country := location.Country
			if country == "" {
				country = location.CountryCode
			}
			why := fmt.Sprintf("%s initiated outbound traffic to %s (%s), which matches the locally configured destination-country watchlist. The country is an approximate registration/routing inference and is not evidence that the endpoint or traffic is malicious.", initiator.IP, country, location.CountryCode)
			evidence := appendEvidence(event.Evidence, "local-geoip", fmt.Sprintf("%s resolved approximately to %s (%s) using %s", responder.IP, country, location.CountryCode, valueOr(location.Source, "the configured local GeoIP database")), 0.88)
			details := map[string]any{"destination_ip": responder.IP, "country": country, "country_code": location.CountryCode, "geo_source": location.Source, "geo_approximate": true}
			if err := emitWithMetadata("network.watched_country", "Outbound traffic to a watched jurisdiction", "informational", 0.72, "destination policy and geopolitical exposure", why, "Resolve the observed domain, identify the initiating process, verify whether a CDN, VPN, proxy, carrier, or expected vendor explains the route, and apply local policy before blocking.", responder.IP, "network.watched_country:"+event.SensorID+":"+initiator.IP+":"+location.CountryCode, evidence, details); err != nil {
				return "", err
			}
		}
	}
	if outbound && suspiciousEgressPorts[responder.Port] {
		why := fmt.Sprintf("%s initiated an outbound %s connection to %s:%d on a port frequently used by remote-access tooling, commodity payloads, or covert services. The port alone is not a verdict.", initiator.IP, strings.ToUpper(event.Transport), responder.IP, responder.Port)
		evidence := appendEvidence(event.Evidence, "network-behavior", fmt.Sprintf("Outbound connection to uncommon remote port %d", responder.Port), 0.86)
		if err := emit("network.suspicious_egress_port", "Outbound connection on a high-risk port", "medium", 0.78, "command and control", why, "Resolve the remote domain, identify the initiating process, and compare timing and volume with the asset baseline.", responder.IP, fmt.Sprintf("network.suspicious_egress_port:%s:%s:%d", event.SensorID, initiator.IP, responder.Port), evidence); err != nil {
			return "", err
		}
	}

	query := normalizeDomain(metadataString(event.Metadata, "dns_question"))
	if query != "" && dnsTunnelLike(query) {
		why := fmt.Sprintf("DNS query %s contains a long, high-entropy label that can resemble encoded data transfer. CDNs, security products, and tracking systems can create similar names.", query)
		evidence := appendEvidence(event.Evidence, "dns-behavior", "Long high-entropy DNS label observed", 0.74)
		dedupKey, keyErr := s.detectionDomainDedupKey(ctx, tx, "network.dns_tunnel_pattern:"+event.SensorID+":", query)
		if keyErr != nil {
			return "", keyErr
		}
		if err := emit("network.dns_tunnel_pattern", "DNS name resembles encoded transport", "medium", 0.7, "covert command and control or exfiltration", why, "Inspect adjacent queries, query volume, record types, and the originating process before classifying the behavior.", query, dedupKey, evidence); err != nil {
			return "", err
		}
	}
	if failureCount := metadataInt(event.Metadata, "dns_failure_count"); failureCount >= 20 {
		why := fmt.Sprintf("%s recorded %d DNS failures in one bounded observation. Bursts can accompany generated-domain discovery, broken software, or configuration drift.", event.Source.IP, failureCount)
		evidence := appendEvidence(event.Evidence, "dns-behavior", fmt.Sprintf("%d DNS failures reported", failureCount), 0.9)
		if err := emit("network.nxdomain_burst", "Burst of failed DNS lookups", "medium", 0.82, "domain generation or discovery failure", why, "Group the failed names by parent domain, inspect the responsible process, and compare the cadence with known update and security agents.", event.Source.IP, "network.nxdomain_burst:"+event.SensorID+":"+event.Source.IP, evidence); err != nil {
			return "", err
		}
	}

	if outbound && net.ParseIP(initiator.IP) != nil && net.ParseIP(responder.IP) != nil {
		stats, err := beaconTiming(ctx, tx, event.SensorID, initiator.IP, responder.IP, responder.Port, event.ObservedAt)
		if err != nil {
			return "", err
		}
		if stats.Observations >= 8 && stats.Span >= 15*time.Minute && stats.Median >= 10*time.Second && stats.Median <= 2*time.Hour && stats.RelativeMAD <= 0.12 && stats.WindowConsistency >= 0.7 {
			role := "unknown"
			if assetID != "" {
				if roleErr := tx.QueryRow(ctx, `SELECT role FROM assets WHERE id=$1`, assetID).Scan(&role); roleErr != nil && roleErr != pgx.ErrNoRows {
					return "", fmt.Errorf("load callback asset role: %w", roleErr)
				}
			}
			var destinationNovel bool
			if flowID != "" {
				if noveltyErr := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM detections WHERE asset_id=$1 AND metadata->>'flow_id'=$2 AND rule_id IN ('network.new_domain_for_asset','network.new_asn_for_asset','network.rare_destination'))`, assetID, flowID).Scan(&destinationNovel); noveltyErr != nil {
					return "", fmt.Errorf("load callback destination novelty: %w", noveltyErr)
				}
			}
			cloudProvider := metadataString(event.Metadata, "cloud_provider")
			processPath := firstNonEmpty(metadataString(event.Metadata, "process_path"), metadataString(event.Metadata, "executable"))
			suricataEvidence := strings.EqualFold(metadataString(event.Metadata, "adapter"), "suricata") && metadataString(event.Metadata, "suricata_event_type") == "alert"
			severity, confidence := "high", 0.83
			context := []string{fmt.Sprintf("asset role %s", role)}
			if destinationNovel {
				confidence += 0.05
				context = append(context, "destination novelty is present")
			}
			if suricataEvidence {
				confidence += 0.07
				context = append(context, "Suricata alert evidence is linked")
			}
			if processPath != "" {
				confidence += 0.03
				context = append(context, "bounded process attribution is available")
			}
			if cloudProvider != "" {
				confidence -= 0.12
				severity = "medium"
				context = append(context, cloudProvider+" infrastructure reduces confidence")
			}
			if (role == "workstation" || role == "phone") && !destinationNovel && !suricataEvidence {
				confidence -= 0.05
			}
			confidence = max(0.5, min(0.98, confidence))
			why := fmt.Sprintf("%s contacted %s:%d %d times across %s with a median interval of %s, median absolute deviation of %s, and %.0f%% multi-window consistency; contextual review found %s. Periodicity is supporting evidence, not proof of command-and-control.", initiator.IP, responder.IP, responder.Port, stats.Observations, stats.Span.Round(time.Minute), stats.Median.Round(time.Second), stats.MAD.Round(time.Millisecond), stats.WindowConsistency*100, strings.Join(context, "; "))
			evidence := appendEvidence(event.Evidence, "network-cadence", fmt.Sprintf("observations: %d; span: %s; median interval: %s; median absolute deviation: %s", stats.Observations, stats.Span.Round(time.Minute), stats.Median.Round(time.Second), stats.MAD.Round(time.Millisecond)), 0.88)
			details := map[string]any{"destination_ip": responder.IP, "destination_asn": metadataInt64(event.Metadata, "destination_asn"), "destination_novel": destinationNovel, "asset_role": role, "cloud_provider": cloudProvider, "process_path": processPath, "suricata_evidence": suricataEvidence, "community_id": firstNonEmpty(event.CommunityID, metadataString(event.Metadata, "community_id"))}
			if err := emitWithMetadata("network.beacon_pattern", "Regular outbound callback pattern", severity, confidence, "command and control", why, "Map the destination to observed DNS, identify the process, compare packet sizes, and check whether the cadence persists across restarts or user inactivity.", responder.IP, fmt.Sprintf("network.beacon_pattern:%s:%s:%s:%d", event.SensorID, initiator.IP, responder.IP, responder.Port), evidence, details); err != nil {
				return "", err
			}
		}
		fanout, err := destinationFanout(ctx, tx, event.SensorID, initiator.IP, event.ObservedAt)
		if err != nil {
			return "", err
		}
		if fanout >= 25 {
			why := fmt.Sprintf("%s reached %d distinct remote addresses during a ten-minute window. That can indicate scanning, proxy churn, distributed infrastructure, or an ordinary high-fanout application.", initiator.IP, fanout)
			evidence := appendEvidence(event.Evidence, "network-fanout", fmt.Sprintf("%d remote destinations in ten minutes", fanout), 0.86)
			if err := emit("network.destination_fanout", "Rapid remote destination fan-out", "medium", 0.76, "discovery, proxying, or distributed command infrastructure", why, "Group destinations by domain and ASN, then identify the initiating process and compare the count with the asset baseline.", initiator.IP, "network.destination_fanout:"+event.SensorID+":"+initiator.IP, evidence); err != nil {
				return "", err
			}
		}
	}
	return lastAlertID, nil
}

func (s *Store) ingestAdvertisingIdentifiers(ctx context.Context, tx pgx.Tx, event contracts.Event, assetID, flowID string) (string, error) {
	if event.Kind != contracts.EventNetworkObservation || event.Source.IP == "" {
		return "", nil
	}
	items := metadataObjects(event.Metadata, "advertising_id_hashes")
	if len(items) == 0 {
		return "", nil
	}
	lastAlertID := ""
	seen := map[string]bool{}
	for _, item := range items {
		kind := strings.ToLower(strings.TrimSpace(mapString(item, "kind")))
		hash := strings.ToLower(strings.TrimSpace(mapString(item, "hash")))
		if !validAdvertisingIdentifier(kind, hash) || seen[kind+"\x00"+hash] {
			continue
		}
		seen[kind+"\x00"+hash] = true
		domain := normalizeDomain(firstNonEmpty(mapString(item, "domain"), metadataString(event.Metadata, "tls_server_name"), event.Destination.Hostname))
		source := firstNonEmpty(mapString(item, "source"), valueOr(event.Observation, "privacy-aware-adapter"))
		if len(source) > 128 {
			source = source[:128]
		}
		_, err := tx.Exec(ctx, `INSERT INTO advertising_identifier_sightings(id,identifier_hash,kind,sensor_id,asset_id,source_address,remote_domain,source,first_seen,last_seen)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
			ON CONFLICT(identifier_hash,sensor_id,source_address,remote_domain) DO UPDATE SET last_seen=GREATEST(advertising_identifier_sightings.last_seen,EXCLUDED.last_seen),occurrence_count=advertising_identifier_sightings.occurrence_count+1,asset_id=COALESCE(advertising_identifier_sightings.asset_id,EXCLUDED.asset_id)`, ids.New(), hash, kind, event.SensorID, nullString(assetID), event.Source.IP, domain, source, event.ObservedAt)
		if err != nil {
			return "", fmt.Errorf("upsert advertising identifier sighting: %w", err)
		}
		var identities int
		err = tx.QueryRow(ctx, `SELECT count(DISTINCT sensor_id || ':' || COALESCE(asset_id,'ip:' || host(source_address)))
			FROM advertising_identifier_sightings WHERE identifier_hash=$1 AND last_seen >= $2::timestamptz-interval '30 days'`, hash, event.ObservedAt).Scan(&identities)
		if err != nil {
			return "", fmt.Errorf("count advertising identifier movement: %w", err)
		}
		if identities < 2 || !s.detectionEnabled("privacy.ad_identifier_movement") {
			continue
		}
		fingerprint := hash
		if len(fingerprint) > 19 {
			fingerprint = fingerprint[:19] + "…"
		}
		why := fmt.Sprintf("The same one-way %s advertising identifier fingerprint was observed from %d distinct sensor/device identities within 30 days. This can reflect cross-app or cross-device tracking, a restored/shared profile, address reassignment, or adapter attribution error; Overwatch did not retain the raw identifier.", strings.ToUpper(kind), identities)
		evidence := appendEvidence(event.Evidence, "advertising-identifier", fmt.Sprintf("Hashed %s fingerprint observed across %d identities", strings.ToUpper(kind), identities), 0.9)
		metadata := map[string]any{"analyst": "Maxine", "surface": "privacy", "threat_lens": "cross-context advertising tracking or identifier reuse", "subject": fingerprint, "identifier_kind": kind, "identity_count": identities, "flow_id": flowID, "sensor_id": event.SensorID, "remote_domain": domain}
		alertID, err := upsertDetectionWithMetadata(ctx, tx, "privacy.ad_identifier_movement", "Advertising identifier crossed device identities", "medium", 0.86, assetID, why, "Verify the upstream adapter and asset attribution, identify which apps contacted the associated ad-tech domain, and reset or restrict the advertising identifier if the movement is unexpected.", evidence, metadata, "privacy.ad_identifier_movement:"+hash, event.ObservedAt)
		if err != nil {
			return "", err
		}
		lastAlertID = alertID
	}
	return lastAlertID, nil
}

func validAdvertisingIdentifier(kind, hash string) bool {
	if kind != "idfa" && kind != "gaid" && kind != "aaid" && kind != "advertising-id" {
		return false
	}
	if len(hash) != len("sha256:")+64 || !strings.HasPrefix(hash, "sha256:") {
		return false
	}
	for _, character := range hash[len("sha256:"):] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

var suspiciousEgressPorts = map[uint16]bool{1080: true, 1337: true, 4444: true, 5555: true, 6666: true, 6667: true, 9001: true, 9050: true, 31337: true}

func networkRoles(event contracts.Event) (contracts.Endpoint, contracts.Endpoint, bool) {
	initiator, responder := event.Source, event.Destination
	if value := canonicalIPAddress(metadataString(event.Metadata, "flow_initiator_ip")); value != "" {
		if value == canonicalIPAddress(event.Destination.IP) {
			initiator, responder = event.Destination, event.Source
		}
	} else if response, present := event.Metadata["dns_response"].(bool); present && response {
		initiator, responder = event.Destination, event.Source
	}
	initiatorIP, responderIP := net.ParseIP(initiator.IP), net.ParseIP(responder.IP)
	outbound := networkRolesReliable(event) && initiatorIP != nil && responderIP != nil && ((isHostLocal(initiatorIP) && !isHostLocal(responderIP)) || strings.EqualFold(event.Direction, "outbound"))
	return initiator, responder, outbound
}

func networkRolesReliable(event contracts.Event) bool {
	if _, present := event.Metadata["dns_response"].(bool); present {
		return true
	}
	if metadataString(event.Metadata, "flow_initiator_ip") != "" {
		return !metadataBool(event.Metadata, "flow_initiator_inferred")
	}
	sourceIP, destinationIP := net.ParseIP(event.Source.IP), net.ParseIP(event.Destination.IP)
	direction := strings.ToLower(strings.TrimSpace(event.Direction))
	return (direction == "outbound" || direction == "inbound") && sourceIP != nil && destinationIP != nil
}

func isHostLocal(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

type beaconStats struct {
	Median            time.Duration
	MAD               time.Duration
	RelativeMAD       float64
	Observations      int
	Span              time.Duration
	WindowConsistency float64
}

func beaconTiming(ctx context.Context, tx pgx.Tx, sensorID, sourceIP, destinationIP string, destinationPort uint16, at time.Time) (beaconStats, error) {
	rows, err := tx.Query(ctx, `SELECT observed_at FROM observations
		WHERE sensor_id=$1 AND kind=$2 AND source_ip=$3 AND destination_ip=$4 AND destination_port=$5
		AND observed_at BETWEEN $6::timestamptz-interval '24 hours' AND $6
		ORDER BY observed_at DESC LIMIT 64`, sensorID, contracts.EventNetworkObservation, sourceIP, destinationIP, destinationPort, at)
	if err != nil {
		return beaconStats{}, fmt.Errorf("query callback cadence: %w", err)
	}
	defer rows.Close()
	var times []time.Time
	for rows.Next() {
		var observed time.Time
		if err := rows.Scan(&observed); err != nil {
			return beaconStats{}, err
		}
		times = append(times, observed)
	}
	if err := rows.Err(); err != nil {
		return beaconStats{}, err
	}
	stats := robustPeriodicity(times)
	return stats, nil
}

func periodicity(times []time.Time) (time.Duration, float64) {
	stats := robustPeriodicity(times)
	return stats.Median, stats.RelativeMAD
}

func robustPeriodicity(times []time.Time) beaconStats {
	stats := beaconStats{Observations: len(times), RelativeMAD: 1}
	if len(times) < 3 {
		return stats
	}
	sortedTimes := append([]time.Time(nil), times...)
	sort.Slice(sortedTimes, func(i, j int) bool { return sortedTimes[i].Before(sortedTimes[j]) })
	stats.Span = sortedTimes[len(sortedTimes)-1].Sub(sortedTimes[0])
	intervals := make([]float64, 0, len(sortedTimes)-1)
	for index := 1; index < len(sortedTimes); index++ {
		if interval := sortedTimes[index].Sub(sortedTimes[index-1]).Seconds(); interval > 0 {
			intervals = append(intervals, interval)
		}
	}
	if len(intervals) < 2 {
		return stats
	}
	sortedIntervals := append([]float64(nil), intervals...)
	sort.Float64s(sortedIntervals)
	median := medianFloat(sortedIntervals)
	deviations := make([]float64, len(sortedIntervals))
	for index, interval := range sortedIntervals {
		deviations[index] = math.Abs(interval - median)
	}
	sort.Float64s(deviations)
	mad := medianFloat(deviations)
	stats.Median = time.Duration(median * float64(time.Second))
	stats.MAD = time.Duration(mad * float64(time.Second))
	if median > 0 {
		stats.RelativeMAD = mad / median
	}
	consistent := 0
	tolerance := math.Max(mad*3, median*0.1)
	for _, interval := range intervals {
		if math.Abs(interval-median) <= tolerance {
			consistent++
		}
	}
	stats.WindowConsistency = float64(consistent) / float64(len(intervals))
	if len(intervals) >= 6 {
		middle := len(intervals) / 2
		firstWindow := append([]float64(nil), intervals[:middle]...)
		secondWindow := append([]float64(nil), intervals[middle:]...)
		sort.Float64s(firstWindow)
		sort.Float64s(secondWindow)
		firstMedian, secondMedian := medianFloat(firstWindow), medianFloat(secondWindow)
		larger := math.Max(firstMedian, secondMedian)
		if larger > 0 {
			windowAgreement := 1 - math.Abs(firstMedian-secondMedian)/larger
			stats.WindowConsistency = math.Max(0, math.Min(stats.WindowConsistency, windowAgreement))
		}
	}
	return stats
}

func medianFloat(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	middle := len(values) / 2
	if len(values)%2 == 1 {
		return values[middle]
	}
	return (values[middle-1] + values[middle]) / 2
}

func destinationFanout(ctx context.Context, tx pgx.Tx, sensorID, sourceIP string, at time.Time) (int, error) {
	var count int
	err := tx.QueryRow(ctx, `SELECT count(DISTINCT destination_ip) FROM observations
		WHERE sensor_id=$1 AND kind=$2 AND source_ip=$3 AND direction='outbound'
		AND observed_at BETWEEN $4::timestamptz-interval '10 minutes' AND $4`, sensorID, contracts.EventNetworkObservation, sourceIP, at).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("query destination fanout: %w", err)
	}
	return count, nil
}

func dnsTunnelLike(domain string) bool {
	if len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) >= 42 && shannonEntropy(label) >= 4.1 {
			return true
		}
	}
	return len(domain) >= 120 && shannonEntropy(strings.ReplaceAll(domain, ".", "")) >= 4.0
}

func shannonEntropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, character := range strings.ToLower(value) {
		counts[character]++
		total++
	}
	entropy := 0.0
	for _, count := range counts {
		probability := float64(count) / float64(total)
		entropy -= probability * math.Log2(probability)
	}
	return entropy
}

func normalizeDomain(value string) string {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if value == "" || len(value) > 253 || strings.HasPrefix(value, "sha256:") || net.ParseIP(value) != nil || strings.ContainsAny(value, " /\\") {
		return ""
	}
	for _, character := range value {
		if unicode.IsLetter(character) || unicode.IsDigit(character) || character == '.' || character == '-' || character == '_' {
			continue
		}
		return ""
	}
	return value
}

func metadataObjects(metadata map[string]any, key string) []map[string]any {
	value := metadata[key]
	switch items := value.(type) {
	case []map[string]any:
		return items
	case []any:
		result := make([]map[string]any, 0, len(items))
		for _, item := range items {
			if object, ok := item.(map[string]any); ok {
				result = append(result, object)
			}
		}
		return result
	default:
		return nil
	}
}

func mapString(values map[string]any, key string) string {
	value, _ := values[key].(string)
	return value
}

func metadataInt(metadata map[string]any, key string) int {
	switch value := metadata[key].(type) {
	case int:
		return value
	case float64:
		return int(value)
	case json.Number:
		parsed, _ := value.Int64()
		return int(parsed)
	default:
		return 0
	}
}

func appendEvidence(existing []contracts.Evidence, source, summary string, confidence float64) []contracts.Evidence {
	result := append([]contracts.Evidence(nil), existing...)
	result = append(result, contracts.Evidence{ID: "evidence-" + stableKey(source+":"+summary), Source: source, Summary: summary, Confidence: confidence})
	return result
}

func stableKey(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:12])
}

func (s *Store) registrableDomainHints(domain string) (managed, legacy string) {
	_, managed, _ = s.domainParts(domain)
	_, legacy, _ = domainParts(domain)
	return managed, legacy
}

func (s *Store) activeRegistrableDomainHints(ctx context.Context, domain string) (managed, legacy string) {
	managed, legacy = s.registrableDomainHints(domain)
	if !localEnrichmentCurrent(ctx) {
		// A process whose database-visible activation is stale must not publish
		// baseline or detection identities derived from its older managed PSL.
		return legacy, legacy
	}
	return managed, legacy
}

func (s *Store) detectionDomainDedupKey(ctx context.Context, tx pgx.Tx, prefix, domain string) (string, error) {
	managed, legacy := s.activeRegistrableDomainHints(ctx, domain)
	fallback := normalizeDomain(domain)
	managed, legacy = firstNonEmpty(managed, fallback), firstNonEmpty(legacy, fallback)
	managedKey, legacyKey := prefix+managed, prefix+legacy
	if managedKey == legacyKey {
		return managedKey, nil
	}
	var managedExists, legacyExists bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM detections WHERE dedup_key=$1),
		EXISTS(SELECT 1 FROM detections WHERE dedup_key=$2)`, managedKey, legacyKey).Scan(&managedExists, &legacyExists); err != nil {
		return "", fmt.Errorf("preserve historical domain detection key: %w", err)
	}
	if managedExists {
		return managedKey, nil
	}
	if legacyExists {
		return legacyKey, nil
	}
	return managedKey, nil
}

func humanIndicator(indicator string) string { return strings.ReplaceAll(indicator, "-", " ") }
