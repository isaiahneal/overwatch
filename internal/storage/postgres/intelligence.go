package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/isaiahneal/overcast/internal/ids"
	"github.com/isaiahneal/overcast/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

func ingestDomainEvidence(ctx context.Context, tx pgx.Tx, event contracts.Event) error {
	record := func(address, domain, source string, confidence float64) error {
		address = strings.TrimSpace(address)
		domain = normalizeDomain(domain)
		if net.ParseIP(address) == nil || domain == "" {
			return nil
		}
		_, err := tx.Exec(ctx, `INSERT INTO domain_resolutions(id,sensor_id,address,domain,source,confidence,first_seen,last_seen)
			VALUES($1,$2,$3,$4,$5,$6,$7,$7)
			ON CONFLICT(sensor_id,address,domain,source) DO UPDATE SET last_seen=GREATEST(domain_resolutions.last_seen,EXCLUDED.last_seen),confidence=GREATEST(domain_resolutions.confidence,EXCLUDED.confidence)`, ids.New(), event.SensorID, address, domain, source, confidence, event.ObservedAt)
		if err != nil {
			return fmt.Errorf("upsert domain resolution: %w", err)
		}
		return nil
	}
	if err := record(event.Source.IP, event.Source.Hostname, valueOr(event.Observation, "endpoint"), 0.72); err != nil {
		return err
	}
	if err := record(event.Destination.IP, event.Destination.Hostname, valueOr(event.Observation, "endpoint"), 0.72); err != nil {
		return err
	}
	for _, resolution := range metadataObjects(event.Metadata, "dns_resolutions") {
		if err := record(mapString(resolution, "address"), mapString(resolution, "domain"), "passive-dns", 0.92); err != nil {
			return err
		}
	}
	query := normalizeDomain(metadataString(event.Metadata, "dns_question"))
	if query == "" {
		return nil
	}
	queryType := firstNonEmpty(metadataString(event.Metadata, "dns_question_type"), "unknown")
	responseCode := metadataString(event.Metadata, "dns_response_code")
	_, err := tx.Exec(ctx, `INSERT INTO dns_observations(id,asset_id,event_id,query_name,query_type,response_code,observed_at) VALUES($1,NULL,$2,$3,$4,$5,$6)`, ids.New(), event.EventID, query, queryType, nullString(responseCode), event.ObservedAt)
	if err != nil {
		return fmt.Errorf("insert DNS observation: %w", err)
	}
	return nil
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
	lastAlertID := ""
	emit := func(ruleID, title, severity string, confidence float64, lens, why, recommendation, subject, dedup string, evidence []contracts.Evidence) error {
		if !s.detectionEnabled(ruleID) {
			return nil
		}
		metadata := map[string]any{"analyst": "Maxine", "surface": "network", "threat_lens": lens, "subject": subject, "flow_id": flowID, "sensor_id": event.SensorID}
		alertID, err := upsertDetectionWithMetadata(ctx, tx, ruleID, title, severity, confidence, assetID, why, recommendation, evidence, metadata, dedup, event.ObservedAt)
		if err == nil {
			lastAlertID = alertID
		}
		return err
	}

	initiator, responder, outbound := networkRoles(event)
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
		if err := emit("network.dns_tunnel_pattern", "DNS name resembles encoded transport", "medium", 0.7, "covert command and control or exfiltration", why, "Inspect adjacent queries, query volume, record types, and the originating process before classifying the behavior.", query, "network.dns_tunnel_pattern:"+event.SensorID+":"+registeredDomainHint(query), evidence); err != nil {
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
		mean, jitter, observations, err := beaconTiming(ctx, tx, event.SensorID, initiator.IP, responder.IP, responder.Port, event.ObservedAt)
		if err != nil {
			return "", err
		}
		if observations >= 5 && mean >= 10*time.Second && mean <= 2*time.Hour && jitter <= 0.12 {
			why := fmt.Sprintf("%s contacted %s:%d %d times with an average interval of %s and %.0f%% timing jitter. Regular callbacks can resemble a beacon, while schedulers and health checks can behave the same way.", initiator.IP, responder.IP, responder.Port, observations, mean.Round(time.Second), jitter*100)
			evidence := appendEvidence(event.Evidence, "network-cadence", fmt.Sprintf("%d callbacks; mean interval %s; jitter %.1f%%", observations, mean.Round(time.Second), jitter*100), 0.88)
			if err := emit("network.beacon_pattern", "Regular outbound callback pattern", "high", 0.83, "command and control", why, "Map the destination to observed DNS, identify the process, compare packet sizes, and check whether the cadence persists across restarts or user inactivity.", responder.IP, fmt.Sprintf("network.beacon_pattern:%s:%s:%s:%d", event.SensorID, initiator.IP, responder.IP, responder.Port), evidence); err != nil {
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

var suspiciousEgressPorts = map[uint16]bool{1080: true, 1337: true, 4444: true, 5555: true, 6666: true, 6667: true, 9001: true, 9050: true, 31337: true}

func networkRoles(event contracts.Event) (contracts.Endpoint, contracts.Endpoint, bool) {
	initiator, responder := event.Source, event.Destination
	if value := metadataString(event.Metadata, "flow_initiator_ip"); value != "" && value == event.Destination.IP {
		initiator, responder = event.Destination, event.Source
	}
	initiatorIP, responderIP := net.ParseIP(initiator.IP), net.ParseIP(responder.IP)
	outbound := initiatorIP != nil && responderIP != nil && ((isHostLocal(initiatorIP) && !isHostLocal(responderIP)) || strings.EqualFold(event.Direction, "outbound"))
	return initiator, responder, outbound
}

func isHostLocal(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func beaconTiming(ctx context.Context, tx pgx.Tx, sensorID, sourceIP, destinationIP string, destinationPort uint16, at time.Time) (time.Duration, float64, int, error) {
	rows, err := tx.Query(ctx, `SELECT observed_at FROM observations
		WHERE sensor_id=$1 AND kind=$2 AND source_ip=$3 AND destination_ip=$4 AND destination_port=$5
		AND observed_at BETWEEN $6::timestamptz-interval '6 hours' AND $6
		ORDER BY observed_at DESC LIMIT 12`, sensorID, contracts.EventNetworkObservation, sourceIP, destinationIP, destinationPort, at)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("query callback cadence: %w", err)
	}
	defer rows.Close()
	var times []time.Time
	for rows.Next() {
		var observed time.Time
		if err := rows.Scan(&observed); err != nil {
			return 0, 0, 0, err
		}
		times = append(times, observed)
	}
	if err := rows.Err(); err != nil {
		return 0, 0, 0, err
	}
	mean, jitter := periodicity(times)
	return mean, jitter, len(times), nil
}

func periodicity(times []time.Time) (time.Duration, float64) {
	if len(times) < 3 {
		return 0, 1
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	intervals := make([]float64, 0, len(times)-1)
	for index := 1; index < len(times); index++ {
		interval := times[index].Sub(times[index-1]).Seconds()
		if interval <= 0 {
			continue
		}
		intervals = append(intervals, interval)
	}
	if len(intervals) < 2 {
		return 0, 1
	}
	mean := 0.0
	for _, interval := range intervals {
		mean += interval
	}
	mean /= float64(len(intervals))
	variance := 0.0
	for _, interval := range intervals {
		variance += math.Pow(interval-mean, 2)
	}
	variance /= float64(len(intervals))
	return time.Duration(mean * float64(time.Second)), math.Sqrt(variance) / mean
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

func registeredDomainHint(domain string) string {
	labels := strings.Split(domain, ".")
	if len(labels) <= 2 {
		return domain
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

func humanIndicator(indicator string) string { return strings.ReplaceAll(indicator, "-", " ") }
