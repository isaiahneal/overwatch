package postgres

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func hardeningEvent(id string, observedAt time.Time) contracts.Event {
	return contracts.Event{
		SchemaVersion: contracts.SchemaVersion,
		EventID:       id, IdempotencyKey: "idem-" + id, SensorID: "sensor-v12-hardening",
		Kind: contracts.EventNetworkObservation, ObservedAt: observedAt, Interface: "en0", IPVersion: 4, Transport: "tcp",
		Source: contracts.Endpoint{MAC: "02:00:00:00:20:01", IP: "192.168.20.10", Port: 52000}, Destination: contracts.Endpoint{IP: "203.0.113.20", Port: 443},
		Packets: 1, Bytes: 100, Direction: "outbound", Observation: "integration-hardening",
		Evidence: []contracts.Evidence{{ID: "evidence-" + id, Source: "integration", Summary: "Hardening regression fixture", Confidence: 1}},
		Metadata: map[string]any{},
	}
}

func TestV12ConcurrentOperatorSessionCapIsSerialized(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const maximum = 3
	var group sync.WaitGroup
	errorsBySession := make(chan error, 12)
	for index := range 12 {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			session := storage.OperatorSession{
				ID: "concurrent-session-" + fmt.Sprint(index), TokenHash: fmt.Sprintf("%064x", index+1), CSRFHash: fmt.Sprintf("%064x", index+101),
				Actor: "integration", CreatedAt: now.Add(time.Duration(index) * time.Millisecond), ExpiresAt: now.Add(time.Hour), UserAgentHash: fmt.Sprintf("%064x", index+201),
			}
			errorsBySession <- store.CreateOperatorSession(ctx, session, maximum)
		}(index)
	}
	group.Wait()
	close(errorsBySession)
	for err := range errorsBySession {
		if err != nil {
			t.Fatal(err)
		}
	}
	var active int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM operator_sessions WHERE revoked_at IS NULL AND expires_at>now()`).Scan(&active); err != nil || active != maximum {
		t.Fatalf("active sessions=%d err=%v", active, err)
	}
}

func TestV12FlowEndpointIdentityIsScopedBySensor(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-a','Sensor A'),('sensor-b','Sensor B')`); err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES ('asset-a','Asset A',1,'fixture',$1,$1),('asset-b','Asset B',1,'fixture',$1,$1)`,
		`INSERT INTO ip_address_observations(id,asset_id,sensor_id,address,first_seen,last_seen,confidence) VALUES ('ip-a','asset-a','sensor-a','192.168.1.10',$1,$1,1),('ip-b','asset-b','sensor-b','192.168.1.10',$1,$1,1)`,
		`INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port) VALUES ('flow-a','flow-key-a','sensor-a',4,'tcp','192.168.1.10',50001,'203.0.113.10',443,'outbound',$1,$1,'192.168.1.10',50001,'203.0.113.10',443), ('flow-b','flow-key-b','sensor-b',4,'tcp','192.168.1.10',50002,'203.0.113.11',443,'outbound',$1,$1,'192.168.1.10',50002,'203.0.113.11',443)`,
	}
	for _, statement := range statements {
		if _, err := store.Pool().Exec(ctx, statement, now); err != nil {
			t.Fatal(err)
		}
	}
	page, err := store.ListFlows(ctx, storage.ListOptions{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	assetsBySensor := map[string]string{}
	for _, flow := range page.Items {
		assetsBySensor[flow.SensorID] = flow.Initiator.AssetID
	}
	if assetsBySensor["sensor-a"] != "asset-a" || assetsBySensor["sensor-b"] != "asset-b" {
		t.Fatalf("cross-sensor endpoint identities=%v", assetsBySensor)
	}
}

func TestV12InvestigationEvidencePaginationReachesOlderRows(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	seedV12PerformanceIdentity(t, ctx, store)
	seedInvestigationEvidence(t, ctx, store, 225)
	first, err := store.InvestigationEvidence(ctx, "investigation-performance", storage.ListOptions{Limit: 100})
	if err != nil || len(first.Items) != 100 || first.NextCursor == "" {
		t.Fatalf("first page rows=%d cursor=%q err=%v", len(first.Items), first.NextCursor, err)
	}
	second, err := store.InvestigationEvidence(ctx, "investigation-performance", storage.ListOptions{Limit: 100, Cursor: first.NextCursor})
	if err != nil || len(second.Items) != 100 || second.NextCursor == "" {
		t.Fatalf("second page rows=%d cursor=%q err=%v", len(second.Items), second.NextCursor, err)
	}
	third, err := store.InvestigationEvidence(ctx, "investigation-performance", storage.ListOptions{Limit: 100, Cursor: second.NextCursor})
	if err != nil || len(third.Items) != 25 || third.NextCursor != "" {
		t.Fatalf("third page rows=%d cursor=%q err=%v", len(third.Items), third.NextCursor, err)
	}
	if first.Items[99].ObservedAt.Before(second.Items[0].ObservedAt) || second.Items[99].ObservedAt.Before(third.Items[0].ObservedAt) {
		t.Fatal("evidence cursor order regressed")
	}
}

func TestV12FlowSessionsPreserveDurationAndTupleReuseBoundaries(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	forward := hardeningEvent("evt-flow-session-forward", start.Add(30*time.Second))
	forward.Metadata = map[string]any{
		"flow_first_seen": start.Format(time.RFC3339Nano), "flow_last_seen": start.Add(30 * time.Second).Format(time.RFC3339Nano),
		"flow_initiator_ip": forward.Source.IP, "flow_initiator_port": int(forward.Source.Port), "flow_initiator_inferred": false,
		"aggregate_direction": "forward", "capture_complete": true, "flush_reason": "idle-timeout",
	}
	if _, err := store.Ingest(ctx, forward); err != nil {
		t.Fatal(err)
	}
	reverse := forward
	reverse.EventID, reverse.IdempotencyKey = "evt-flow-session-reverse", "idem-evt-flow-session-reverse"
	reverse.Source, reverse.Destination = forward.Destination, forward.Source
	reverse.Packets, reverse.Bytes = 2, 250
	reverse.Direction = "inbound"
	reverse.Metadata = map[string]any{}
	for key, value := range forward.Metadata {
		reverse.Metadata[key] = value
	}
	reverse.Metadata["aggregate_direction"] = "reverse"
	if _, err := store.Ingest(ctx, reverse); err != nil {
		t.Fatal(err)
	}
	var count int
	var firstSeen, lastSeen time.Time
	var packetsForward, packetsReverse int64
	if err := store.Pool().QueryRow(ctx, `SELECT count(*),min(first_seen),max(last_seen),sum(packets_forward),sum(packets_reverse) FROM flows`).Scan(&count, &firstSeen, &lastSeen, &packetsForward, &packetsReverse); err != nil {
		t.Fatal(err)
	}
	if count != 1 || !firstSeen.Equal(start) || !lastSeen.Equal(start.Add(30*time.Second)) || packetsForward+packetsReverse != 3 {
		t.Fatalf("merged flow count=%d range=%s..%s packets=%d/%d", count, firstSeen, lastSeen, packetsForward, packetsReverse)
	}
	later := hardeningEvent("evt-flow-session-later", start.Add(10*time.Minute+20*time.Second))
	later.Metadata = map[string]any{
		"flow_first_seen": start.Add(10 * time.Minute).Format(time.RFC3339Nano), "flow_last_seen": start.Add(10*time.Minute + 20*time.Second).Format(time.RFC3339Nano),
		"flow_initiator_ip": later.Source.IP, "flow_initiator_port": int(later.Source.Port), "flow_initiator_inferred": false,
		"aggregate_direction": "forward", "capture_complete": true, "flush_reason": "idle-timeout",
	}
	if _, err := store.Ingest(ctx, later); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM flows`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("tuple-reuse flow count=%d err=%v", count, err)
	}
}

func TestV12OutOfOrderServiceDoesNotRegressCurrentFingerprint(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	store.ConfigureDetections(config.Default().Detections.Rules)
	base := time.Date(2026, 8, 24, 13, 0, 0, 0, time.UTC)
	newer := hardeningEvent("evt-service-newer", base.Add(2*time.Minute))
	newer.Kind = contracts.EventServiceObservation
	newer.Service = &contracts.Service{Port: 8443, Protocol: "tcp", Name: "https", Product: "Fixture", Version: "2.0", Confidence: 90}
	if _, err := store.Ingest(ctx, newer); err != nil {
		t.Fatal(err)
	}
	older := newer
	older.EventID, older.IdempotencyKey, older.ObservedAt = "evt-service-older", "idem-evt-service-older", base.Add(time.Minute)
	older.Service = &contracts.Service{Port: 8443, Protocol: "tcp", Name: "https", Product: "Fixture", Version: "1.0", Confidence: 80}
	older.Evidence = []contracts.Evidence{{ID: "evidence-service-older", Source: "integration", Summary: "Delayed service fixture", Confidence: 1}}
	if _, err := store.Ingest(ctx, older); err != nil {
		t.Fatal(err)
	}
	var version string
	var changes int
	if err := store.Pool().QueryRow(ctx, `SELECT version FROM services WHERE port=8443`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM detections WHERE rule_id='service.version_changed'`).Scan(&changes); err != nil {
		t.Fatal(err)
	}
	if version != "2.0" || changes != 0 {
		t.Fatalf("current service version=%q delayed-change detections=%d", version, changes)
	}
}

func TestV12StrongMACConflictDoesNotMergeOnCurrentIP(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	store.ConfigureDetections(config.Default().Detections.Rules)
	base := time.Date(2026, 8, 24, 14, 0, 0, 0, time.UTC)
	first := hardeningEvent("evt-mac-owner-a", base)
	first.Source.IP, first.Source.MAC = "192.168.20.50", "02:00:00:00:50:01"
	firstResult, err := store.Ingest(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	second := hardeningEvent("evt-mac-owner-b", base.Add(time.Minute))
	second.Source.IP, second.Source.MAC = first.Source.IP, "02:00:00:00:50:02"
	secondResult, err := store.Ingest(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	var conflictDetections int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM detections WHERE rule_id IN ('identity.ip_conflict','network.arp_conflict','asset.identity_changed')`).Scan(&conflictDetections); err != nil {
		t.Fatal(err)
	}
	if firstResult.AssetID == secondResult.AssetID || conflictDetections == 0 {
		t.Fatalf("assets merged=%v conflict detections=%d", firstResult.AssetID == secondResult.AssetID, conflictDetections)
	}
}

func TestV12ZeroTTLAndStoragePrivacyBoundary(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 8, 24, 15, 0, 0, 0, time.UTC)
	dns := hardeningEvent("evt-zero-ttl-dns", base)
	dns.Transport = "udp"
	dns.Destination = contracts.Endpoint{IP: "192.168.20.1", Port: 53}
	dns.Metadata = map[string]any{"dns_response": false, "dns_question": "zero.example.test", "dns_resolutions": []map[string]any{{"domain": "zero.example.test", "address": "203.0.113.77", "ttl": 0}}}
	if _, err := store.Ingest(ctx, dns); err != nil {
		t.Fatal(err)
	}
	flow := hardeningEvent("evt-zero-ttl-flow", base.Add(time.Second))
	flow.Destination = contracts.Endpoint{IP: "203.0.113.77", Port: 443}
	flowResult, err := store.Ingest(ctx, flow)
	if err != nil {
		t.Fatal(err)
	}
	var copied int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM domain_attribution_evidence WHERE flow_id=$1 AND attribution_source='client-scoped-dns'`, flowResult.FlowID).Scan(&copied); err != nil {
		t.Fatal(err)
	}
	if copied != 0 {
		t.Fatalf("zero-TTL evidence copied to later flow %d times", copied)
	}
	private := hardeningEvent("evt-private-storage", base.Add(2*time.Second))
	private.Metadata = map[string]any{"nested": map[string]any{"rawPacketBase64": "sensitive"}}
	if _, err := store.Ingest(ctx, private); err == nil {
		t.Fatal("storage accepted nested raw packet metadata")
	}
	var stored int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM observations WHERE event_id=$1`, private.EventID).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("private observation stored=%d err=%v", stored, err)
	}
}

func TestV12SuppressionConfirmationDeletionAndExpiryRefreshRisk(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	store.ConfigureDetections(config.Default().Detections.Rules)
	base := time.Date(2026, 8, 24, 16, 0, 0, 0, time.UTC)
	event := hardeningEvent("evt-suppression-hardening", base)
	event.Metadata = map[string]any{"adapter": "suricata", "suricata_event_type": "alert", "suricata_flow_id": "suppression-hardening", "signature_id": 4242, "signature": "Hardening fixture alert", "severity": 2, "flow_initiator_ip": event.Source.IP, "flow_initiator_port": int(event.Source.Port), "flow_initiator_inferred": false}
	if _, err := store.Ingest(ctx, event); err != nil {
		t.Fatal(err)
	}
	page, err := store.ListInvestigations(ctx, structToListOptions(10))
	if err != nil || len(page.Items) == 0 {
		t.Fatalf("investigation page=%+v err=%v", page, err)
	}
	investigation := page.Items[0]
	if _, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "rule", MatchValue: "suricata.alert", Reason: "requires confirmation", Actor: "integration"}); err == nil {
		t.Fatal("broad permanent suppression did not require confirmation")
	}
	direct, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "investigation", MatchValue: investigation.ID, Reason: "temporary direct control", Actor: "integration"})
	if err != nil {
		t.Fatal(err)
	}
	suppressed, err := store.GetInvestigation(ctx, investigation.ID)
	if err != nil || !suppressed.Suppressed || suppressed.RiskScore != 0 {
		t.Fatalf("suppressed investigation=%+v err=%v", suppressed, err)
	}
	if err := store.DeleteSuppression(ctx, direct.ID, "integration"); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.GetInvestigation(ctx, investigation.ID)
	if err != nil || reopened.Suppressed || reopened.RiskScore == 0 {
		t.Fatalf("reopened investigation=%+v err=%v", reopened, err)
	}
	expires := store.currentTime().Add(time.Hour)
	expiring, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "investigation", MatchValue: investigation.ID, Reason: "expiring direct control", Actor: "integration", ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `UPDATE suppressions SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE id=$1`, expiring.ID); err != nil {
		t.Fatal(err)
	}
	afterExpiry, err := store.GetInvestigation(ctx, investigation.ID)
	if err != nil || afterExpiry.Suppressed || afterExpiry.RiskScore == 0 {
		t.Fatalf("expired investigation=%+v err=%v", afterExpiry, err)
	}
}

func TestV12SuppressionRecomputeCompletesBeyondTenThousandInvestigations(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	const retainedInvestigations = 10_001
	policyTime := store.currentTime()
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed)
		SELECT
			'investigation-suppression-scale-'||lpad(item::text,5,'0'),
			'Suppression scale fixture','open',10,1,'',$1,$1,
			'correlation-suppression-scale-'||lpad(item::text,5,'0'),
			'Bounded keyset suppression recomputation fixture','[]'::jsonb,'[]'::jsonb,false
		FROM generate_series(1,$2) AS item`, policyTime, retainedInvestigations); err != nil {
		t.Fatal(err)
	}
	targetID := fmt.Sprintf("investigation-suppression-scale-%05d", retainedInvestigations)

	direct, err := store.CreateSuppression(ctx, contracts.Suppression{
		Scope: "investigation", MatchValue: targetID, Reason: "large retained history create fixture", Actor: "integration",
	})
	if err != nil {
		t.Fatalf("create suppression with %d retained investigations: %v", retainedInvestigations, err)
	}
	assertSuppressed := func(want bool) {
		t.Helper()
		var suppressed bool
		if err := store.Pool().QueryRow(ctx, `SELECT suppressed FROM investigations WHERE id=$1`, targetID).Scan(&suppressed); err != nil {
			t.Fatal(err)
		}
		if suppressed != want {
			t.Fatalf("target suppressed=%t want=%t", suppressed, want)
		}
	}
	assertSuppressed(true)
	if err := store.DeleteSuppression(ctx, direct.ID, "integration"); err != nil {
		t.Fatalf("delete suppression with %d retained investigations: %v", retainedInvestigations, err)
	}
	assertSuppressed(false)

	expiresAt := policyTime.Add(time.Hour)
	expiring, err := store.CreateSuppression(ctx, contracts.Suppression{
		Scope: "investigation", MatchValue: targetID, Reason: "large retained history expiry fixture", Actor: "integration", ExpiresAt: &expiresAt,
	})
	if err != nil {
		t.Fatalf("create expiring suppression with %d retained investigations: %v", retainedInvestigations, err)
	}
	assertSuppressed(true)
	if _, err := store.Pool().Exec(ctx, `UPDATE suppressions SET created_at=$2,expires_at=$3 WHERE id=$1`, expiring.ID, policyTime.Add(-2*time.Hour), policyTime.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	page, err := store.ListSuppressions(ctx, storage.ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("read suppressions while expiring with %d retained investigations: %v", retainedInvestigations, err)
	}
	assertSuppressed(false)
	foundExpired := false
	for _, suppression := range page.Items {
		if suppression.ID == expiring.ID {
			foundExpired = true
			if suppression.Enabled {
				t.Fatal("expired suppression remained enabled")
			}
		}
	}
	if !foundExpired {
		t.Fatal("expired suppression was not returned after refresh")
	}
}

func TestV12BroadSuppressionRecomputeCompletesBeyondTenThousandInvestigations(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	const retainedInvestigations = 10_001
	policyTime := store.currentTime()
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed)
		SELECT
			'investigation-broad-suppression-scale-'||lpad(item::text,5,'0'),
			'Broad suppression scale fixture','open',20,1,'203.0.113.80',$1,$1,
			'correlation-broad-suppression-scale-'||lpad(item::text,5,'0'),
			'Batched broad suppression recomputation fixture','[]'::jsonb,'[]'::jsonb,false
		FROM generate_series(1,$2) AS item`, policyTime, retainedInvestigations); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO detections(
			id,rule_id,title,severity,confidence,why,recommendation,evidence,dedup_key,
			first_occurrence,last_occurrence,metadata)
		SELECT
			'detection-broad-suppression-scale-'||lpad(item::text,5,'0'),
			'network.beacon_pattern','Broad suppression scale fixture','medium',1,
			'Batched broad suppression recomputation fixture','Inspect the fixture','[]'::jsonb,
			'dedup-broad-suppression-scale-'||lpad(item::text,5,'0'),$1,$1,
			jsonb_build_object('destination_ip','203.0.113.80','subject','203.0.113.80')
		FROM generate_series(1,$2) AS item`, policyTime, retainedInvestigations); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigation_evidence(
			id,investigation_id,evidence_type,resource_id,detection_id,summary,confidence,source,metadata,observed_at)
		SELECT
			'evidence-broad-suppression-scale-'||lpad(item::text,5,'0'),
			'investigation-broad-suppression-scale-'||lpad(item::text,5,'0'),'detection',
			'detection-broad-suppression-scale-'||lpad(item::text,5,'0'),
			'detection-broad-suppression-scale-'||lpad(item::text,5,'0'),
			'Batched broad suppression recomputation fixture',1,'integration','{}'::jsonb,$1
		FROM generate_series(1,$2) AS item`, policyTime, retainedInvestigations); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO suppressions(
			id,scope,match_value,reason,actor,created_at,enabled)
		SELECT
			'suppression-unrelated-scale-'||lpad(item::text,5,'0'),'rule',
			'unrelated.rule.'||lpad(item::text,5,'0'),'Unrelated active suppression scale fixture',
			'integration',$1,true
		FROM generate_series(1,$2) AS item`, policyTime, retainedInvestigations); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `ANALYZE investigations,investigation_evidence,detections,suppressions`); err != nil {
		t.Fatal(err)
	}
	plan := explainPlan(t, ctx, store, `SELECT DISTINCT s.scope,s.match_value
		FROM suppressions s JOIN unnest($2::text[],$3::text[]) AS candidate(scope,match_value)
			ON candidate.scope=s.scope AND candidate.match_value=s.match_value
		WHERE s.enabled AND (s.expires_at IS NULL OR s.expires_at>$1)
		ORDER BY s.scope,s.match_value`, policyTime, []string{"rule"}, []string{"network.beacon_pattern"})
	if !strings.Contains(plan, "suppressions_active_scope_idx") || strings.Contains(plan, "Seq Scan on suppressions") {
		t.Fatalf("bounded suppression-candidate lookup did not use its partial index:\n%s", plan)
	}

	expiresAt := policyTime.Add(time.Hour)
	broad, err := store.CreateSuppression(ctx, contracts.Suppression{
		Scope: "rule", MatchValue: "network.beacon_pattern", Reason: "large matching history create fixture", Actor: "integration", ExpiresAt: &expiresAt,
	})
	if err != nil {
		t.Fatalf("create broad suppression with %d matching investigations: %v", retainedInvestigations, err)
	}
	assertBroadState := func(wantSuppressed bool) {
		t.Helper()
		var count int
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM investigations WHERE suppressed=$1`, wantSuppressed).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != retainedInvestigations {
			t.Fatalf("investigations with suppressed=%t: %d want %d", wantSuppressed, count, retainedInvestigations)
		}
	}
	assertBroadState(true)
	if err := store.DeleteSuppression(ctx, broad.ID, "integration"); err != nil {
		t.Fatalf("delete broad suppression with %d matching investigations: %v", retainedInvestigations, err)
	}
	assertBroadState(false)

	broad, err = store.CreateSuppression(ctx, contracts.Suppression{
		Scope: "rule", MatchValue: "network.beacon_pattern", Reason: "large matching history expiry fixture", Actor: "integration", ExpiresAt: &expiresAt,
	})
	if err != nil {
		t.Fatalf("create expiring broad suppression with %d matching investigations: %v", retainedInvestigations, err)
	}
	assertBroadState(true)
	if _, err := store.Pool().Exec(ctx, `UPDATE suppressions SET created_at=$2,expires_at=$3 WHERE id=$1`, broad.ID, policyTime.Add(-2*time.Hour), policyTime.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListSuppressions(ctx, storage.ListOptions{Limit: 10}); err != nil {
		t.Fatalf("expire broad suppression with %d matching investigations: %v", retainedInvestigations, err)
	}
	assertBroadState(false)
}

func TestV12BulkDirectSuppressionExpiryUsesBoundedFallback(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	const expiredSuppressions = 10_001
	policyTime := store.currentTime()
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed)
		SELECT
			'investigation-expiry-scale-'||lpad(item::text,5,'0'),
			'Expiry scale fixture','open',10,1,'',$1,$1,
			'correlation-expiry-scale-'||lpad(item::text,5,'0'),
			'Bounded expiry fallback fixture','[]'::jsonb,'[]'::jsonb,true
		FROM generate_series(1,$2) AS item`, policyTime.Add(-2*time.Hour), expiredSuppressions); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO suppressions(
			id,scope,match_value,reason,actor,created_at,expires_at,enabled)
		SELECT
			'suppression-expiry-scale-'||lpad(item::text,5,'0'),'investigation',
			'investigation-expiry-scale-'||lpad(item::text,5,'0'),
			'Bounded expiry fallback fixture','integration',$1,$2,true
		FROM generate_series(1,$3) AS item`, policyTime.Add(-2*time.Hour), policyTime.Add(-time.Hour), expiredSuppressions); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListSuppressions(ctx, storage.ListOptions{Limit: 10}); err != nil {
		t.Fatalf("expire %d direct suppressions: %v", expiredSuppressions, err)
	}
	var enabled, stillSuppressed int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM suppressions WHERE enabled`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM investigations WHERE suppressed`).Scan(&stillSuppressed); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 || stillSuppressed != 0 {
		t.Fatalf("bulk expiry left enabled=%d suppressed_investigations=%d", enabled, stillSuppressed)
	}
}

func TestV12DelayedEvidenceDoesNotMatchExpiredSuppression(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	store.ConfigureDetections(config.Default().Detections.Rules)
	policyTime := time.Date(2031, 2, 3, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return policyTime }
	expires := policyTime.Add(time.Hour)
	suppression, err := store.CreateSuppression(ctx, contracts.Suppression{
		Scope:      "rule",
		MatchValue: "suricata.alert",
		Reason:     "bounded replay policy fixture",
		Actor:      "integration",
		ExpiresAt:  &expires,
	})
	if err != nil {
		t.Fatal(err)
	}

	policyTime = expires.Add(time.Minute)
	observedAt := expires.Add(-time.Minute)
	event := hardeningEvent("evt-delayed-after-suppression-expiry", observedAt)
	event.Metadata = map[string]any{
		"adapter":                 "suricata",
		"suricata_event_type":     "alert",
		"suricata_flow_id":        "delayed-suppression-fixture",
		"signature_id":            4343,
		"signature":               "Delayed suppression fixture alert",
		"severity":                2,
		"flow_initiator_ip":       event.Source.IP,
		"flow_initiator_port":     int(event.Source.Port),
		"flow_initiator_inferred": false,
	}
	if _, err := store.Ingest(ctx, event); err != nil {
		t.Fatal(err)
	}

	var investigationID string
	var risk int
	var suppressed bool
	var firstSeen, lastSeen time.Time
	err = store.Pool().QueryRow(ctx, `SELECT i.id,i.risk_score,i.suppressed,i.first_seen,i.last_seen
		FROM investigations i
		WHERE EXISTS (
			SELECT 1 FROM investigation_evidence e JOIN detections d ON d.id=e.detection_id
			WHERE e.investigation_id=i.id AND d.rule_id='suricata.alert'
		)
		ORDER BY i.id LIMIT 1`).Scan(&investigationID, &risk, &suppressed, &firstSeen, &lastSeen)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || risk == 0 {
		t.Fatalf("delayed evidence used expired policy: risk=%d suppressed=%t", risk, suppressed)
	}
	if !firstSeen.Equal(observedAt) || !lastSeen.Equal(observedAt) {
		t.Fatalf("evidence time changed: first=%s last=%s want=%s", firstSeen, lastSeen, observedAt)
	}
	var evidenceObservedAt time.Time
	if err := store.Pool().QueryRow(ctx, `SELECT e.observed_at
		FROM investigation_evidence e JOIN detections d ON d.id=e.detection_id
		WHERE e.investigation_id=$1 AND d.rule_id='suricata.alert'
		ORDER BY e.observed_at,e.id LIMIT 1`, investigationID).Scan(&evidenceObservedAt); err != nil {
		t.Fatal(err)
	}
	if !evidenceObservedAt.Equal(observedAt) {
		t.Fatalf("attached evidence time=%s want=%s", evidenceObservedAt, observedAt)
	}
	var enabled bool
	var matchCount int64
	if err := store.Pool().QueryRow(ctx, `SELECT enabled,match_count FROM suppressions WHERE id=$1`, suppression.ID).Scan(&enabled, &matchCount); err != nil {
		t.Fatal(err)
	}
	if !enabled || matchCount != 0 {
		t.Fatalf("expired suppression mutated during delayed ingestion: enabled=%t match_count=%d", enabled, matchCount)
	}
	refreshed, err := store.GetInvestigation(ctx, investigationID)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Suppressed || refreshed.RiskScore == 0 {
		t.Fatalf("expiry refresh changed delayed evidence priority: %+v", refreshed)
	}
}

func TestV12MixedEvidenceSuppressionIsOrderIndependent(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC()
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-suppression-order','Suppression order fixture')`); err != nil {
		t.Fatal(err)
	}
	for _, assetID := range []string{"asset-suppressed-first", "asset-suppressed-last"} {
		if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES($1,$1,1,'fixture',$2,$2)`, assetID, base); err != nil {
			t.Fatal(err)
		}
	}
	ingestSignals := func(assetID string, ruleIDs []string) {
		t.Helper()
		tx, err := store.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		for _, ruleID := range ruleIDs {
			metadata := map[string]any{"destination_ip": "203.0.113.90", "destination_asn": int64(64590), "subject": "203.0.113.90"}
			if _, err := upsertDetectionWithMetadata(ctx, tx, ruleID, ruleID, "medium", 0.8, assetID, "fixture explanation", "fixture action", []contracts.Evidence{{ID: "evidence-" + ruleID, Source: "integration", Summary: "order-independent suppression fixture", Confidence: 1}}, metadata, assetID+":"+ruleID, base); err != nil {
				t.Fatalf("upsert %s: %v", ruleID, err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ingestSignals("asset-suppressed-first", []string{"network.new_asn_for_asset", "network.beacon_pattern"})
	ingestSignals("asset-suppressed-last", []string{"network.beacon_pattern", "network.new_asn_for_asset"})
	investigationIDs := map[string]string{}
	for _, assetID := range []string{"asset-suppressed-first", "asset-suppressed-last"} {
		var investigationID string
		var risk int
		var suppressed bool
		if err := store.Pool().QueryRow(ctx, `SELECT id,risk_score,suppressed FROM investigations WHERE primary_asset_id=$1`, assetID).Scan(&investigationID, &risk, &suppressed); err != nil {
			t.Fatal(err)
		}
		if risk != 30 || suppressed {
			t.Fatalf("asset=%s initial risk=%d suppressed=%t", assetID, risk, suppressed)
		}
		investigationIDs[assetID] = investigationID
	}

	expires := store.currentTime().Add(time.Hour)
	broad, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "rule", MatchValue: "network.new_asn_for_asset", Reason: "suppress existing ASN novelty", Actor: "integration", ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	assertPartial := func(wantRisk int, wantPartialReason bool) {
		t.Helper()
		for assetID, investigationID := range investigationIDs {
			investigation, err := store.GetInvestigation(ctx, investigationID)
			if err != nil {
				t.Fatal(err)
			}
			hasPartialReason := false
			for _, component := range investigation.ScoreBreakdown {
				hasPartialReason = hasPartialReason || strings.Contains(component.Reason, "1 of 2 evidence signals")
			}
			if investigation.RiskScore != wantRisk || investigation.Suppressed || hasPartialReason != wantPartialReason {
				t.Fatalf("asset=%s risk=%d suppressed=%t partial_reason=%t", assetID, investigation.RiskScore, investigation.Suppressed, hasPartialReason)
			}
		}
	}
	assertPartial(20, true)
	if err := store.DeleteSuppression(ctx, broad.ID, "integration"); err != nil {
		t.Fatal(err)
	}
	assertPartial(30, false)

	expires = store.currentTime().Add(time.Hour)
	expiring, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "rule", MatchValue: "network.new_asn_for_asset", Reason: "expiring existing ASN novelty", Actor: "integration", ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	assertPartial(20, true)
	if _, err := store.Pool().Exec(ctx, `UPDATE suppressions SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 minute' WHERE id=$1`, expiring.ID); err != nil {
		t.Fatal(err)
	}
	assertPartial(30, false)
}

func TestV12AssetDestinationSuppressionMatchesIPAddressWhenDomainIsPrimary(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC()
	const assetID = "asset-destination-suppression"
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-asset-destination-suppression','Asset destination suppression fixture')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES($1,$1,1,'fixture',$2,$2)`, assetID, base); err != nil {
		t.Fatal(err)
	}
	tx, err := store.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	metadata := map[string]any{
		"destination_ip":     "203.0.113.91",
		"destination_domain": "api.example.com",
		"registrable_domain": "example.com",
		"subject":            "api.example.com",
	}
	if _, err := upsertDetectionWithMetadata(ctx, tx, "network.new_domain_for_asset", "New domain for asset", "low", 0.8, assetID, "fixture explanation", "fixture action", []contracts.Evidence{{ID: "evidence-asset-destination-suppression", Source: "integration", Summary: "asset destination suppression fixture", Confidence: 1}}, metadata, "asset-destination-suppression", base); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var investigationID string
	var initialRisk int
	if err := store.Pool().QueryRow(ctx, `SELECT id,risk_score FROM investigations WHERE primary_asset_id=$1`, assetID).Scan(&investigationID, &initialRisk); err != nil {
		t.Fatal(err)
	}
	if initialRisk == 0 {
		t.Fatal("fixture investigation did not start with positive risk")
	}
	suppression, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "asset-destination", MatchValue: assetID + "|203.0.113.91", Reason: "expected destination for this asset", Actor: "integration"})
	if err != nil {
		t.Fatal(err)
	}
	suppressed, err := store.GetInvestigation(ctx, investigationID)
	if err != nil || !suppressed.Suppressed || suppressed.RiskScore != 0 {
		t.Fatalf("IP-scoped asset destination suppression did not match domain-primary evidence: investigation=%+v err=%v", suppressed, err)
	}
	if err := store.DeleteSuppression(ctx, suppression.ID, "integration"); err != nil {
		t.Fatal(err)
	}
	restored, err := store.GetInvestigation(ctx, investigationID)
	if err != nil || restored.Suppressed || restored.RiskScore != initialRisk {
		t.Fatalf("removing asset destination suppression did not restore risk: investigation=%+v initial_risk=%d err=%v", restored, initialRisk, err)
	}
}

func TestV12AssetDestinationSuppressionCandidatesAreCanonicalAndDeduplicated(t *testing.T) {
	candidates := assetDestinationSuppressionCandidates("asset-candidate", "API.Example.COM.", map[string]any{
		"destination_ip":     "2001:0db8:0:0:0:0:0:1",
		"destination_domain": "api.example.com",
		"registrable_domain": "Example.COM.",
		"subject":            "API.Example.COM.",
	})
	want := []string{
		"asset-candidate|api.example.com",
		"asset-candidate|2001:db8::1",
		"asset-candidate|example.com",
	}
	if fmt.Sprint(candidates) != fmt.Sprint(want) {
		t.Fatalf("asset destination candidates=%v want %v", candidates, want)
	}
	if candidates := assetDestinationSuppressionCandidates("", "api.example.com", map[string]any{"destination_ip": "203.0.113.91"}); len(candidates) != 0 {
		t.Fatalf("asset-scoped candidates without an asset=%v", candidates)
	}
	longSubject := strings.Repeat("x", 511) + "界" + strings.Repeat("y", 88)
	boundedSubject := strings.Repeat("x", 511) + "界"
	longCandidates := assetDestinationSuppressionCandidates("asset-candidate", boundedString(longSubject, 512), map[string]any{"subject": longSubject})
	if fmt.Sprint(longCandidates) != fmt.Sprint([]string{"asset-candidate|" + boundedSubject, "asset-candidate|" + longSubject}) {
		t.Fatalf("long subject candidates do not preserve bounded and full identities: %v", longCandidates)
	}
	mappedCandidates := assetDestinationSuppressionCandidates("asset-candidate", "0:0:0:0:0:ffff:c000:201", map[string]any{"destination_ip": "::ffff:192.0.2.1"})
	if fmt.Sprint(mappedCandidates) != fmt.Sprint([]string{"asset-candidate|192.0.2.1"}) {
		t.Fatalf("IPv4-mapped IPv6 candidates=%v want unmapped IPv4 identity", mappedCandidates)
	}
	spaceCandidates := assetDestinationSuppressionCandidates("asset-candidate", "\tExample.COM\t", map[string]any{"subject": "\tExample.COM\t"})
	if fmt.Sprint(spaceCandidates) != fmt.Sprint([]string{"asset-candidate|example.com"}) {
		t.Fatalf("whitespace-wrapped candidates=%v want Go TrimSpace domain identity", spaceCandidates)
	}
}
