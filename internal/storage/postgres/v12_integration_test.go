package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/auth"
	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5/pgxpool"
)

const v12IntegrationDatabaseEnvironment = "OVERWATCH_TEST_DATABASE_URL"

func openIsolatedIntegrationStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	databaseURL := os.Getenv(v12IntegrationDatabaseEnvironment)
	if databaseURL == "" {
		t.Skip(v12IntegrationDatabaseEnvironment + " is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("v12_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	store, err := Open(ctx, config.Database{URL: parsed.String(), MaxConnections: 8})
	if err != nil {
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
		t.Fatal(err)
	}
	// Integration fixtures use fixed historical timestamps so their relative
	// ordering remains deterministic as wall time advances. The dedicated
	// storage-boundary test overrides this clock to exercise future rejection.
	store.now = func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() {
		store.Close()
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	return store, ctx
}

func TestV12UpgradeFromPriorMigrationPreservesHistory(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if _, err := store.Pool().Exec(ctx, `CREATE TABLE schema_migrations (version bigint PRIMARY KEY, name text NOT NULL, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	files, err := migrationFiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		version, err := migrationVersion(name)
		if err != nil {
			t.Fatal(err)
		}
		if version > 5 {
			break
		}
		if err := applyMigration(ctx, store.Pool(), name); err != nil {
			t.Fatalf("apply prior migration %s: %v", name, err)
		}
	}
	observedAt := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-v11','Prior sensor')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES('asset-v11','Prior asset',0.8,'prior evidence',$1,$1)`, observedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,vendor,identity_confidence,confidence_reason,first_seen,last_seen) VALUES('asset-v11-oversized',$1,$2,0.8,'prior evidence',$3,$3)`, strings.Repeat("N", 600), strings.Repeat("V", 1500), observedAt); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 40; index++ {
		hostname := fmt.Sprintf("%03d-%s.test", index, strings.Repeat("h", 235))
		if _, err := store.Pool().Exec(ctx, `INSERT INTO hostnames(id,asset_id,name,source,first_seen,last_seen,confidence) VALUES($1,'asset-v11-oversized',$2,'upgrade-fixture',$3,$3,0.75)`, fmt.Sprintf("hostname-v11-%03d", index), hostname, observedAt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO ingestion_failures(id,reason,raw_event) VALUES('legacy-sensitive-quarantine','legacy rejected event','{"password":"legacy-secret"}'::jsonb)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO ingestion_failures(id,sensor_id,event_id,reason,raw_event,quarantined_at)
		SELECT 'legacy-quarantine-'||entry::text,'sensor-v11','legacy-event-'||entry::text,'legacy diagnostic',NULL,$1::timestamptz + entry * interval '1 microsecond'
		FROM generate_series(1,10001) AS entry`, observedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port) VALUES('flow-v11','prior-key','sensor-v11',4,'tcp','192.0.2.10',42000,'198.51.100.20',443,'outbound',$1,$1,'192.0.2.10',42000,'198.51.100.20',443)`, observedAt); err != nil {
		t.Fatal(err)
	}

	before, err := Status(ctx, store.Pool())
	if err != nil || before.Current != 5 || len(before.Pending) < 3 {
		t.Fatalf("prior status=%+v err=%v", before, err)
	}
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("upgrade migration: %v", err)
	}
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("idempotent migration rerun: %v", err)
	}
	after, err := Status(ctx, store.Pool())
	if err != nil || after.Current != 12 || len(after.Pending) != 0 {
		t.Fatalf("upgraded status=%+v err=%v", after, err)
	}

	asset, err := store.GetAsset(ctx, "asset-v11")
	if err != nil || asset.DisplayName != "Prior asset" || asset.Role != "unknown" {
		t.Fatalf("prior asset after upgrade=%+v err=%v", asset, err)
	}
	flows, err := store.ListFlows(ctx, storage.ListOptions{Limit: 10})
	if err != nil || len(flows.Items) != 1 {
		t.Fatalf("prior flows after upgrade=%+v err=%v", flows, err)
	}
	flow := flows.Items[0]
	if flow.ID != "flow-v11" || flow.Partial || !flow.CaptureComplete || flow.CommunityID != "" {
		t.Fatalf("prior flow received unsafe defaults: %+v", flow)
	}
	var titleLength, subtitleLength, termsLength int
	if err := store.Pool().QueryRow(ctx, `SELECT length(title),length(subtitle),length(terms) FROM search_entries WHERE resource_type='asset' AND resource_id='asset-v11-oversized'`).Scan(&titleLength, &subtitleLength, &termsLength); err != nil || titleLength != 512 || subtitleLength != 1024 || termsLength > 8192 {
		t.Fatalf("bounded upgrade search lengths title=%d subtitle=%d terms=%d err=%v", titleLength, subtitleLength, termsLength, err)
	}
	var quarantine string
	if err := store.Pool().QueryRow(ctx, `SELECT raw_event::text FROM ingestion_failures WHERE id='legacy-sensitive-quarantine'`).Scan(&quarantine); err != nil || strings.Contains(quarantine, "legacy-secret") || quarantine != `{"diagnostic_bytes": 0}` {
		t.Fatalf("legacy quarantine was not redacted: raw=%q err=%v", quarantine, err)
	}
	var quarantineCount int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM ingestion_failures`).Scan(&quarantineCount); err != nil || quarantineCount != 10002 {
		t.Fatalf("upgrade changed retained quarantine history: count=%d err=%v", quarantineCount, err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO ingestion_failures(id,reason,raw_event) VALUES('unsafe-quarantine','fixture','{"payload":"forbidden"}'::jsonb)`); err == nil {
		t.Fatal("diagnostic-only quarantine constraint accepted an arbitrary event body")
	}
	var coverage string
	if err := store.Pool().QueryRow(ctx, `SELECT coverage_mode FROM sensors WHERE id='sensor-v11'`).Scan(&coverage); err != nil || coverage != "unknown" {
		t.Fatalf("prior sensor coverage=%q err=%v", coverage, err)
	}
}

func TestV12SuricataInvestigationSuppressionAndSearchPersistence(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	// Keep the complete fixture window behind wall time because suppression
	// expiry is intentionally evaluated against both evidence time and current
	// operator time during score recomputation.
	observedAt := time.Now().UTC().Add(-8 * time.Hour).Truncate(time.Second)
	event := contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        "evt-suricata-v12-1",
		IdempotencyKey: "suricata:v12:1",
		SensorID:       "sensor-suricata",
		Kind:           contracts.EventNetworkObservation,
		ObservedAt:     observedAt,
		Interface:      "en0",
		IPVersion:      4,
		Transport:      "tcp",
		Source:         contracts.Endpoint{MAC: "02:00:00:00:12:01", IP: "192.168.50.10", Port: 53000},
		Destination:    contracts.Endpoint{IP: "203.0.113.40", Port: 443, Hostname: "edge.example.test"},
		Packets:        8,
		Bytes:          4096,
		Direction:      "outbound",
		Observation:    "suricata-eve",
		CommunityID:    "1:fixture-community-v12",
		JA4:            "t13d1516h2_8daaf6152771_02713d6af862",
		Partial:        true,
		FlushReason:    "capacity",
		Evidence:       []contracts.Evidence{{ID: "eve-alert-1", Source: "suricata", Summary: "fixture IDS signature", Confidence: 0.92}},
		Metadata: map[string]any{
			"adapter":             "suricata",
			"suricata_event_type": "alert",
			"suricata_flow_id":    "424242",
			"signature_id":        int64(2100498),
			"signature_revision":  7,
			"signature":           "ET MALWARE deterministic fixture",
			"category":            "A Network Trojan was Detected",
			"severity":            1,
			"action":              "allowed",
			"tls_server_name":     "edge.example.test",
		},
	}
	first, err := store.Ingest(ctx, event)
	if err != nil {
		t.Fatalf("first Suricata ingest: %v", err)
	}
	if first.AssetID == "" || first.FlowID == "" || first.AlertID == "" || first.Duplicate {
		t.Fatalf("incomplete first result: %+v", first)
	}
	duplicate, err := store.Ingest(ctx, event)
	if err != nil || !duplicate.Duplicate {
		t.Fatalf("duplicate Suricata ingest=%+v err=%v", duplicate, err)
	}

	for table, want := range map[string]int{"observations": 1, "suricata_evidence": 1, "ja4_observations": 1} {
		var got int
		if err := store.Pool().QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&got); err != nil || got != want {
			t.Fatalf("%s count=%d want=%d err=%v", table, got, want, err)
		}
	}
	flows, err := store.ListFlows(ctx, storage.ListOptions{Limit: 10})
	if err != nil || len(flows.Items) != 1 {
		t.Fatalf("list flow=%+v err=%v", flows, err)
	}
	flow := flows.Items[0]
	if flow.CommunityID != event.CommunityID || !flow.Partial || flow.CaptureComplete || flow.FlushReason != "capacity" {
		t.Fatalf("partial/correlation state lost: %+v", flow)
	}
	if len(flow.Attributions) == 0 || !flow.Attributions[0].Selected || flow.Attributions[0].Source != "tls-or-quic-server-name" {
		t.Fatalf("exact hostname attribution missing: %+v", flow.Attributions)
	}

	investigations, err := store.ListInvestigations(ctx, storage.ListOptions{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	var idsInvestigation contracts.Investigation
	for _, item := range investigations.Items {
		if item.Title == "ET MALWARE deterministic fixture" {
			idsInvestigation = item
			break
		}
	}
	if idsInvestigation.ID == "" || idsInvestigation.RiskScore != 45 || idsInvestigation.EvidenceCount != 1 || idsInvestigation.Suppressed {
		t.Fatalf("IDS investigation=%+v", idsInvestigation)
	}
	detail, err := store.GetInvestigation(ctx, idsInvestigation.ID)
	if err != nil || len(detail.SupportingEvidence) != 1 || detail.SupportingEvidence[0].Metadata["community_id"] != event.CommunityID {
		t.Fatalf("investigation detail=%+v err=%v", detail, err)
	}
	if detail.SupportingEvidence[0].Metadata["rule_id"] != "suricata.alert" {
		t.Fatalf("investigation evidence omitted its stable rule identity: %+v", detail.SupportingEvidence[0].Metadata)
	}
	var concurrent sync.WaitGroup
	ingestErrors := make(chan error, 8)
	for index := 0; index < 8; index++ {
		concurrent.Add(1)
		go func(index int) {
			defer concurrent.Done()
			repeated := event
			repeated.EventID = fmt.Sprintf("evt-suricata-v12-concurrent-%d", index)
			repeated.IdempotencyKey = fmt.Sprintf("suricata:v12:concurrent:%d", index)
			repeated.ObservedAt = observedAt.Add(time.Duration(index+1) * time.Second)
			repeated.Metadata = cloneMetadata(event.Metadata)
			_, ingestErr := store.Ingest(ctx, repeated)
			ingestErrors <- ingestErr
		}(index)
	}
	concurrent.Wait()
	close(ingestErrors)
	for ingestErr := range ingestErrors {
		if ingestErr != nil {
			t.Fatalf("concurrent investigation correlation: %v", ingestErr)
		}
	}
	detail, err = store.GetInvestigation(ctx, idsInvestigation.ID)
	if err != nil || detail.OccurrenceCount != 9 || detail.EvidenceCount != 1 || len(detail.SupportingEvidence) != 1 {
		t.Fatalf("concurrently correlated investigation=%+v err=%v", detail, err)
	}
	var correlatedObservations, correlatedSuricata int
	if err := store.Pool().QueryRow(ctx, `SELECT (SELECT count(*) FROM observations),(SELECT count(*) FROM suricata_evidence)`).Scan(&correlatedObservations, &correlatedSuricata); err != nil || correlatedObservations != 9 || correlatedSuricata != 9 {
		t.Fatalf("concurrent persisted evidence observations=%d suricata=%d err=%v", correlatedObservations, correlatedSuricata, err)
	}
	for _, status := range []string{"acknowledged", "resolved", "open"} {
		updated, err := store.UpdateInvestigation(ctx, idsInvestigation.ID, status, "integration-operator", "deterministic lifecycle")
		if err != nil || updated.Status != status {
			t.Fatalf("update investigation to %s: %+v err=%v", status, updated, err)
		}
	}
	directSuppression, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "investigation", MatchValue: idsInvestigation.ID, Reason: "known current case", Actor: "integration-operator"})
	if err != nil {
		t.Fatalf("create direct investigation suppression: %v", err)
	}
	detail, err = store.GetInvestigation(ctx, idsInvestigation.ID)
	if err != nil || !detail.Suppressed || detail.RiskScore != 0 || detail.ScoreBreakdown[len(detail.ScoreBreakdown)-1].Factor != "scoped operator suppression" {
		t.Fatalf("direct investigation suppression did not reduce current priority: %+v err=%v", detail, err)
	}
	if err := store.DeleteSuppression(ctx, directSuppression.ID, "integration-operator"); err != nil {
		t.Fatalf("delete direct investigation suppression: %v", err)
	}
	searchResults, err := store.Search(ctx, "fixture-community-v12", 5000)
	if err != nil || len(searchResults) == 0 || len(searchResults) > 200 {
		t.Fatalf("bounded Community ID search=%+v err=%v", searchResults, err)
	}
	if _, err := store.Search(ctx, strings.Repeat("x", 257), 10); err == nil {
		t.Fatal("oversized search query was accepted")
	}

	roleAsset, err := store.UpdateAssetRole(ctx, first.AssetID, "server", "integration-operator", "fixture role")
	if err != nil || roleAsset.Role != "server" {
		t.Fatalf("role update=%+v err=%v", roleAsset, err)
	}
	timeline, err := store.AssetTimeline(ctx, first.AssetID, storage.TimelineOptions{Limit: 2})
	if err != nil || len(timeline.Items) != 2 || timeline.NextCursor == "" {
		t.Fatalf("bounded asset timeline=%+v err=%v", timeline, err)
	}

	suppression, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: "rule", MatchValue: "suricata.alert", Reason: "known deterministic fixture", Actor: "integration-operator", ConfirmedPermanent: true})
	if err != nil {
		t.Fatal(err)
	}
	suppressedEvent := event
	suppressedEvent.EventID = "evt-suricata-v12-2"
	suppressedEvent.IdempotencyKey = "suricata:v12:2"
	suppressedEvent.CommunityID = "1:fixture-community-v12-suppressed"
	suppressedEvent.ObservedAt = observedAt.Add(7 * time.Hour)
	suppressedEvent.Metadata = cloneMetadata(event.Metadata)
	suppressedEvent.Metadata["signature_id"] = int64(2100499)
	suppressedEvent.Metadata["signature"] = "ET MALWARE suppressed deterministic fixture"
	if _, err := store.Ingest(ctx, suppressedEvent); err != nil {
		t.Fatalf("suppressed ingest: %v", err)
	}
	suppressions, err := store.ListSuppressions(ctx, storage.ListOptions{Limit: 10})
	var matchedSuppression contracts.Suppression
	for _, candidate := range suppressions.Items {
		if candidate.ID == suppression.ID {
			matchedSuppression = candidate
			break
		}
	}
	if err != nil || matchedSuppression.ID == "" || matchedSuppression.MatchCount != 1 || matchedSuppression.LastMatchedAt == nil {
		t.Fatalf("suppression match state=%+v err=%v", suppressions, err)
	}
	var suppressedRisk int
	var suppressed bool
	if err := store.Pool().QueryRow(ctx, `SELECT risk_score,suppressed FROM investigations WHERE title=$1`, "ET MALWARE suppressed deterministic fixture").Scan(&suppressedRisk, &suppressed); err != nil || suppressedRisk != 0 || !suppressed {
		t.Fatalf("suppressed investigation risk=%d suppressed=%v err=%v", suppressedRisk, suppressed, err)
	}
	var evidenceRows int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM suricata_evidence WHERE event_id=$1`, suppressedEvent.EventID).Scan(&evidenceRows); err != nil || evidenceRows != 1 {
		t.Fatalf("suppression deleted source evidence: rows=%d err=%v", evidenceRows, err)
	}
	if err := store.DeleteSuppression(ctx, suppression.ID, "integration-operator"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteSuppression(ctx, suppression.ID, "integration-operator"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("second suppression deletion err=%v", err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO suppressions(id,scope,match_value,reason,actor,created_at,expires_at,enabled) VALUES('suppression-expired-v12','rule','suricata.alert','expired fixture','integration-operator',$1,$2,true)`, observedAt, observedAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	expiredSuppressionEvent := event
	expiredSuppressionEvent.EventID = "evt-suricata-v12-3"
	expiredSuppressionEvent.IdempotencyKey = "suricata:v12:3"
	expiredSuppressionEvent.CommunityID = "1:fixture-community-v12-expired"
	expiredSuppressionEvent.ObservedAt = observedAt.Add(2 * time.Hour)
	expiredSuppressionEvent.Metadata = cloneMetadata(event.Metadata)
	expiredSuppressionEvent.Metadata["signature_id"] = int64(2100500)
	expiredSuppressionEvent.Metadata["signature"] = "ET MALWARE expired suppression fixture"
	if _, err := store.Ingest(ctx, expiredSuppressionEvent); err != nil {
		t.Fatalf("expired-suppression ingest: %v", err)
	}
	var expiredRisk, expiredMatchCount int
	var expiredSuppressed bool
	if err := store.Pool().QueryRow(ctx, `SELECT risk_score,suppressed FROM investigations WHERE title=$1`, "ET MALWARE expired suppression fixture").Scan(&expiredRisk, &expiredSuppressed); err != nil || expiredRisk != 45 || expiredSuppressed {
		t.Fatalf("expired suppression affected investigation risk=%d suppressed=%v err=%v", expiredRisk, expiredSuppressed, err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT match_count FROM suppressions WHERE id='suppression-expired-v12'`).Scan(&expiredMatchCount); err != nil || expiredMatchCount != 0 {
		t.Fatalf("expired suppression match_count=%d err=%v", expiredMatchCount, err)
	}
}

func TestV12WeakSignalsCombineIntoOneExplainableInvestigation(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 8, 25, 18, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-correlation','Correlation fixture')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES('asset-correlation','Correlation asset',1,'fixture',$1,$1)`, at); err != nil {
		t.Fatal(err)
	}
	tx, err := store.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	evidence := []contracts.Evidence{{ID: "correlation-evidence", Source: "integration-fixture", Summary: "deterministic weak signal", Confidence: 0.9}}
	for _, signal := range []struct {
		ruleID, title string
	}{
		{"network.new_asn_for_asset", "New ASN for asset"},
		{"network.beacon_pattern", "Regular outbound callback pattern"},
	} {
		metadata := map[string]any{"surface": "network", "destination_ip": "203.0.113.90", "subject": "203.0.113.90"}
		if _, err := upsertDetectionWithMetadata(ctx, tx, signal.ruleID, signal.title, "medium", 0.8, "asset-correlation", "fixture explanation", "fixture action", evidence, metadata, signal.ruleID+":fixture", at); err != nil {
			t.Fatalf("correlate %s: %v", signal.ruleID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	investigations, err := store.ListInvestigations(ctx, storage.ListOptions{Limit: 10})
	if err != nil || len(investigations.Items) != 1 {
		t.Fatalf("combined investigations=%+v err=%v", investigations, err)
	}
	combined := investigations.Items[0]
	if combined.RiskScore != 30 || combined.EvidenceCount != 2 || len(combined.ScoreBreakdown) != 2 {
		t.Fatalf("combined score/evidence=%+v", combined)
	}
}

func TestV12InboundNIDSCorrelationAndBoundedSearchRegistry(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 8, 25, 19, 0, 0, 0, time.UTC)
	longSignature := strings.Repeat("N", 1024)
	makeInbound := func(sensorID, eventID string) contracts.Event {
		return contracts.Event{
			SchemaVersion: contracts.SchemaVersion, EventID: eventID, IdempotencyKey: sensorID + ":" + eventID,
			SensorID: sensorID, Kind: contracts.EventNetworkObservation, ObservedAt: at,
			IPVersion: 4, Transport: "tcp", Direction: "inbound", Packets: 4, Bytes: 2048,
			Source:      contracts.Endpoint{IP: "198.51.100.55", Port: 43123},
			Destination: contracts.Endpoint{IP: "192.168.50.25", MAC: "02:00:00:00:12:25", Port: 443, Hostname: "lab-server.local"},
			Observation: "suricata-eve", CommunityID: "1:shared-fixture+/==",
			Evidence: []contracts.Evidence{{ID: "evidence-" + eventID, Source: "suricata", Summary: "bounded inbound NIDS fixture", Confidence: 0.92}},
			Metadata: map[string]any{
				"adapter": "suricata", "suricata_event_type": "alert", "suricata_flow_id": "9001",
				"signature_id": int64(990001), "signature": longSignature, "category": "Fixture category", "severity": 1, "action": "allowed",
				"vendor": strings.Repeat("V", 1500), "destination_asn": int64(64555), "destination_asn_organization": "Fixture Transit ASN",
				"cloud_provider": "Fixture Cloud", "cloud_service": "Fixture Edge", "cloud_region": "lab-east-1", "process_path": "/Applications/Fixture Agent.app/Contents/MacOS/fixture-agent",
			},
		}
	}
	first, err := store.Ingest(ctx, makeInbound("sensor-inbound-a", "evt-inbound-a"))
	if err != nil || first.AssetID == "" || first.FlowID == "" || first.AlertID == "" {
		t.Fatalf("first inbound ingest=%+v err=%v", first, err)
	}
	secondEvent := makeInbound("sensor-inbound-b", "evt-inbound-b")
	secondEvent.ObservedAt = at.Add(time.Second)
	second, err := store.Ingest(ctx, secondEvent)
	if err != nil || second.AssetID == "" || second.AssetID == first.AssetID {
		t.Fatalf("second inbound ingest=%+v first=%+v err=%v", second, first, err)
	}
	asset, err := store.GetAsset(ctx, first.AssetID)
	if err != nil || !containsString(asset.IPs, "192.168.50.25") || containsString(asset.IPs, "198.51.100.55") {
		t.Fatalf("inbound affected asset=%+v err=%v", asset, err)
	}

	investigations, err := store.ListInvestigations(ctx, storage.ListOptions{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	matched := 0
	for _, investigation := range investigations.Items {
		if investigation.Title != strings.Repeat("N", 512) {
			continue
		}
		matched++
		if investigation.PrimaryAssetID == "" || investigation.PrimaryDestination != "198.51.100.55" || investigation.RiskScore != 50 {
			t.Fatalf("inbound investigation=%+v", investigation)
		}
	}
	if matched != 2 {
		t.Fatalf("Community ID merged across sensors; matched investigations=%d all=%+v", matched, investigations.Items)
	}

	for _, query := range []string{first.AlertID, "02:00:00:00:12:25", "1:shared-fixture+/==", "198.51.100.55", "64555", "Fixture Transit", "Fixture Cloud", "fixture-agent"} {
		results, err := store.Search(ctx, query, 20)
		if err != nil || len(results) == 0 {
			t.Fatalf("search %q results=%+v err=%v", query, results, err)
		}
	}
	// Some valid hexadecimal UUID segments, such as 1e5f, resemble scientific
	// notation to PostgreSQL's text-search parser. Search must treat the lexemes
	// already emitted by to_tsvector as data rather than parse them a second time.
	const numericLikeUUID = "0927ed29-1e5f-46f5-8c44-919ffe8a01d7"
	if _, err := store.Pool().Exec(ctx, `INSERT INTO search_entries(resource_type,resource_id,title,route,terms,occurred_at) VALUES('alert',$1,'Scientific-notation UUID regression','#alerts?id='||$1,$1,$2)`, numericLikeUUID, at); err != nil {
		t.Fatal(err)
	}
	results, err := store.Search(ctx, numericLikeUUID, 20)
	if err != nil || len(results) != 1 || results[0].ID != numericLikeUUID {
		t.Fatalf("search scientific-notation UUID %q results=%+v err=%v", numericLikeUUID, results, err)
	}
	var assetTitleLength, assetSubtitleLength int
	if err := store.Pool().QueryRow(ctx, `SELECT length(title),length(subtitle) FROM search_entries WHERE resource_type='asset' AND resource_id=$1`, first.AssetID).Scan(&assetTitleLength, &assetSubtitleLength); err != nil || assetTitleLength > 512 || assetSubtitleLength != 1024 {
		t.Fatalf("runtime asset registry title=%d subtitle=%d err=%v", assetTitleLength, assetSubtitleLength, err)
	}

	hostSubject := strings.Repeat("h", 1024)
	hostEvent := contracts.Event{SchemaVersion: contracts.SchemaVersion, EventID: "evt-host-long-subject", IdempotencyKey: "host:long-subject", SensorID: "sensor-inbound-a", Kind: contracts.EventHostObservation, ObservedAt: at.Add(time.Minute), Observation: "host-intelligence/v1", Host: &contracts.HostObservation{Type: "process", Subject: hostSubject, Indicators: []string{"temporary-path-execution"}}, Evidence: []contracts.Evidence{{ID: "host-long-evidence", Source: "host-intelligence", Summary: "valid long host subject", Confidence: 0.9}}, Metadata: map[string]any{}}
	if result, err := store.Ingest(ctx, hostEvent); err != nil || result.AlertID == "" {
		t.Fatalf("valid long host observation result=%+v err=%v", result, err)
	}
	var maximumInvestigationDestination int
	if err := store.Pool().QueryRow(ctx, `SELECT max(length(primary_destination)) FROM investigations`).Scan(&maximumInvestigationDestination); err != nil || maximumInvestigationDestination > 512 {
		t.Fatalf("investigation destination length=%d err=%v", maximumInvestigationDestination, err)
	}
	quarantineInput := []byte(`{"password":"never-store-this"}`)
	if err := store.Quarantine(ctx, "sensor-inbound-a", "evt-rejected", "privacy boundary fixture", quarantineInput); err != nil {
		t.Fatal(err)
	}
	var quarantineRaw string
	if err := store.Pool().QueryRow(ctx, `SELECT raw_event::text FROM ingestion_failures WHERE event_id='evt-rejected'`).Scan(&quarantineRaw); err != nil || strings.Contains(quarantineRaw, "never-store-this") || !strings.Contains(quarantineRaw, "diagnostic_bytes") {
		t.Fatalf("runtime quarantine retained rejected body raw=%q err=%v", quarantineRaw, err)
	}
}

func TestV12DatasetsScanDiffAndOperatorSessionsPersist(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	recordCount := int64(42)
	expires := now.Add(24 * time.Hour)
	if err := store.UpsertDataset(ctx, contracts.DatasetState{Name: "asn-fixture", Type: "asn", Source: "file:///fixture.mmdb", LocalPath: "/var/lib/overwatch/asn.mmdb", Format: "maxmind-mmdb", Version: "2026-08", Checksum: strings.Repeat("a", 64), LastValidatedAt: &now, ExpiresAt: &expires, RecordCount: &recordCount, Valid: true}); err != nil {
		t.Fatal(err)
	}
	datasets, err := store.ListDatasets(ctx)
	if err != nil || len(datasets) != 1 || datasets[0].Name != "asn-fixture" || datasets[0].Stale || datasets[0].RecordCount == nil || *datasets[0].RecordCount != recordCount {
		t.Fatalf("datasets=%+v err=%v", datasets, err)
	}

	previous := contracts.ScanRun{ID: "scan-v12-previous", SensorID: "scanner-v12", Initiator: "integration-operator", Profile: "routine", AuthorizedScope: "192.168.50.0/24", ActualTargets: []string{"192.168.50.10"}, ScannerBackend: "nmap", ScannerVersion: "7.99", Status: "completed", StartedAt: now.Add(-time.Hour), EffectiveOptions: map[string]any{}}
	current := previous
	current.ID = "scan-v12-current"
	current.ScannerBackend = "arp-scan"
	current.ScannerVersion = "1.10"
	current.StartedAt = now
	partial := previous
	partial.ID = "scan-v12-partial"
	partial.Status = "partial"
	partial.StartedAt = now.Add(-30 * time.Minute)
	for _, scan := range []contracts.ScanRun{previous, partial, current} {
		if err := store.CreateScan(ctx, scan); err != nil {
			t.Fatalf("create scan %s: %v", scan.ID, err)
		}
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES('asset-v12-missing-scan-host','Missing scan host',1,'scan fixture',$1,$1)`, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO scan_findings(id,scan_id,asset_id,finding_type,address,details,observed_at) VALUES('finding-v12-missing-scan-host',$1,'asset-v12-missing-scan-host','host','192.168.50.11','{"status":"up"}'::jsonb,$2)`, previous.ID, previous.StartedAt); err != nil {
		t.Fatal(err)
	}
	previousID, _, _, err := store.PreviousScanSnapshot(ctx, current)
	if err != nil || previousID != previous.ID {
		t.Fatalf("partial scan selected as comparable previous=%q want=%q err=%v", previousID, previous.ID, err)
	}
	diff := contracts.ScanDiff{ScanID: current.ID, PreviousScanID: previous.ID, Items: []contracts.ScanDifference{
		{ID: "scan-diff-v12-1", Type: "new-port", Address: "192.168.50.10", Summary: "tcp/8443 appeared", Before: map[string]any{}, After: map[string]any{"port": 8443}, ObservedAt: now},
		{ID: "scan-diff-v12-missing-host", Type: "missing-host", Address: "192.168.50.11", Summary: "Host missing at 192.168.50.11", Before: map[string]any{"status": "up"}, After: map[string]any{"status": "missing"}, ObservedAt: now},
	}}
	if err := store.RecordScanDiff(ctx, diff); err != nil {
		t.Fatal(err)
	}
	current.ScannerBackend = "nmap"
	current.ScannerVersion = "7.99-fallback"
	current.EffectiveOptions = map[string]any{"backend": "nmap"}
	if err := store.UpdateScan(ctx, current); err != nil {
		t.Fatal(err)
	}
	scans, err := store.ListScans(ctx, storage.ListOptions{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var persistedCurrent contracts.ScanRun
	for _, scan := range scans.Items {
		if scan.ID == current.ID {
			persistedCurrent = scan
			break
		}
	}
	if persistedCurrent.ScannerBackend != "nmap" || persistedCurrent.ScannerVersion != "7.99-fallback" || persistedCurrent.EffectiveOptions["backend"] != "nmap" {
		t.Fatalf("fallback scanner identity not persisted: %+v", persistedCurrent)
	}
	if err := store.RecordScanDiff(ctx, diff); err != nil {
		t.Fatalf("idempotent scan diff retry: %v", err)
	}
	persistedDiff, err := store.ScanDiff(ctx, current.ID)
	if err != nil || persistedDiff.PreviousScanID != previous.ID || len(persistedDiff.Items) != 2 {
		t.Fatalf("scan diff=%+v err=%v", persistedDiff, err)
	}
	var missingDifference contracts.ScanDifference
	for _, item := range persistedDiff.Items {
		if item.ID == "scan-diff-v12-missing-host" {
			missingDifference = item
		}
	}
	if missingDifference.AssetID != "asset-v12-missing-scan-host" {
		t.Fatalf("missing-host diff asset=%q want prior scan asset", missingDifference.AssetID)
	}
	timeline, err := store.AssetTimeline(ctx, "asset-v12-missing-scan-host", storage.TimelineOptions{Limit: 10})
	if err != nil || len(timeline.Items) != 1 || timeline.Items[0].ID != missingDifference.ID || timeline.Items[0].Type != "scan-change" {
		t.Fatalf("missing-host asset timeline=%+v err=%v", timeline, err)
	}

	passwordHash, err := auth.HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetOperatorCredential(ctx, passwordHash, "integration-operator"); err != nil {
		t.Fatal(err)
	}
	expiredSession := storage.OperatorSession{ID: "session-v12-expired", TokenHash: strings.Repeat("e", 64), CSRFHash: strings.Repeat("f", 64), Actor: "integration-operator", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour), UserAgentHash: strings.Repeat("d", 64)}
	if err := store.CreateOperatorSession(ctx, expiredSession, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OperatorSession(ctx, expiredSession.TokenHash); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expired session remained usable: %v", err)
	}
	for index := 0; index < 3; index++ {
		session := storage.OperatorSession{ID: fmt.Sprintf("session-v12-%d", index), TokenHash: fmt.Sprintf("%064x", index+1), CSRFHash: fmt.Sprintf("%064x", index+101), Actor: "integration-operator", CreatedAt: now.Add(time.Duration(index) * time.Second), ExpiresAt: now.Add(time.Hour), UserAgentHash: fmt.Sprintf("%064x", index+201)}
		if err := store.CreateOperatorSession(ctx, session, 2); err != nil {
			t.Fatal(err)
		}
	}
	initialized, active, err := store.OperatorAuthStatus(ctx)
	if err != nil || !initialized || active != 2 {
		t.Fatalf("auth status initialized=%v active=%d err=%v", initialized, active, err)
	}
	if _, err := store.OperatorSession(ctx, fmt.Sprintf("%064x", 1)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("oldest session survived maximum: %v", err)
	}
	revoked, err := store.RevokeAllOperatorSessions(ctx, "integration-operator")
	if err != nil || revoked != 2 {
		t.Fatalf("revoke all=%d err=%v", revoked, err)
	}
	initialized, active, err = store.OperatorAuthStatus(ctx)
	if err != nil || !initialized || active != 0 {
		t.Fatalf("auth status after revoke initialized=%v active=%d err=%v", initialized, active, err)
	}
}

func TestV12ClientScopedDNSAttributionHonorsTTLAndTLSPrecedence(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	baseTime := time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC)
	makeEvent := func(id, mac, sourceIP, destinationIP string, sourcePort, destinationPort uint16, at time.Time, metadata map[string]any) contracts.Event {
		return contracts.Event{SchemaVersion: contracts.SchemaVersion, EventID: id, IdempotencyKey: "fixture:" + id, SensorID: "sensor-dns-attribution", Kind: contracts.EventNetworkObservation, ObservedAt: at, Interface: "en0", IPVersion: 4, Transport: "udp", Source: contracts.Endpoint{MAC: mac, IP: sourceIP, Port: sourcePort}, Destination: contracts.Endpoint{IP: destinationIP, Port: destinationPort}, Packets: 1, Bytes: 128, Direction: "outbound", Observation: "fixture-dns", Evidence: []contracts.Evidence{{ID: "evidence-" + id, Source: "fixture", Summary: "bounded DNS attribution fixture", Confidence: 1}}, Metadata: metadata}
	}
	sharedAddress := "203.0.113.77"
	clientAResolution := makeEvent("dns-client-a", "02:00:00:00:50:0a", "192.168.50.10", "192.168.50.1", 50001, 53, baseTime, map[string]any{"dns_question": "alpha.example.test", "dns_question_type": "A", "dns_resolutions": []map[string]any{{"domain": "alpha.example.test", "address": sharedAddress, "ttl": 60}}})
	clientBResolution := makeEvent("dns-client-b", "02:00:00:00:50:0b", "192.168.50.11", "192.168.50.1", 50002, 53, baseTime.Add(time.Second), map[string]any{"dns_question": "bravo.example.test", "dns_question_type": "A", "dns_resolutions": []map[string]any{{"domain": "bravo.example.test", "address": sharedAddress, "ttl": 60}}})
	for _, event := range []contracts.Event{clientAResolution, clientBResolution} {
		if _, err := store.Ingest(ctx, event); err != nil {
			t.Fatalf("ingest DNS resolution %s: %v", event.EventID, err)
		}
	}
	var sharedResolutionRows int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM domain_attribution_evidence WHERE event_id=ANY($1::text[]) AND shared_destination`, []string{clientAResolution.EventID, clientBResolution.EventID}).Scan(&sharedResolutionRows); err != nil || sharedResolutionRows != 2 {
		t.Fatalf("shared DNS resolution rows=%d want=2 err=%v", sharedResolutionRows, err)
	}
	clientAFlow := makeEvent("flow-client-a", clientAResolution.Source.MAC, clientAResolution.Source.IP, sharedAddress, 51001, 443, baseTime.Add(30*time.Second), nil)
	clientAFlow.Transport = "tcp"
	clientBFlow := makeEvent("flow-client-b", clientBResolution.Source.MAC, clientBResolution.Source.IP, sharedAddress, 51002, 443, baseTime.Add(31*time.Second), nil)
	clientBFlow.Transport = "tcp"
	for _, event := range []contracts.Event{clientAFlow, clientBFlow} {
		if _, err := store.Ingest(ctx, event); err != nil {
			t.Fatalf("ingest attributed flow %s: %v", event.EventID, err)
		}
	}
	assertSelectedDomains := func(eventID string, want []string) {
		t.Helper()
		rows, err := store.Pool().Query(ctx, `SELECT normalized_domain FROM domain_attribution_evidence WHERE event_id=$1 AND selected ORDER BY normalized_domain`, eventID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var domain string
			if err := rows.Scan(&domain); err != nil {
				t.Fatal(err)
			}
			got = append(got, domain)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("event %s selected domains=%v want=%v", eventID, got, want)
		}
	}
	assertSelectedDomains(clientAFlow.EventID, []string{"alpha.example.test"})
	assertSelectedDomains(clientBFlow.EventID, []string{"bravo.example.test"})

	secondClientAResolution := makeEvent("dns-client-a-second", clientAResolution.Source.MAC, clientAResolution.Source.IP, "192.168.50.1", 50003, 53, baseTime.Add(2*time.Second), map[string]any{"dns_question": "alpha-cdn.example.test", "dns_question_type": "A", "dns_resolutions": []map[string]any{{"domain": "alpha-cdn.example.test", "address": sharedAddress, "ttl": 60}}})
	if _, err := store.Ingest(ctx, secondClientAResolution); err != nil {
		t.Fatalf("ingest second same-client DNS resolution: %v", err)
	}
	latestRepeatedResolution := baseTime.Add(11 * time.Second)
	for index := 0; index < 9; index++ {
		repeated := makeEvent(fmt.Sprintf("dns-client-a-repeat-%d", index), clientAResolution.Source.MAC, clientAResolution.Source.IP, "192.168.50.1", uint16(50010+index), 53, baseTime.Add(time.Duration(index+3)*time.Second), map[string]any{"dns_question": "alpha.example.test", "dns_question_type": "A", "dns_resolutions": []map[string]any{{"domain": "alpha.example.test", "address": sharedAddress, "ttl": 60}}})
		if _, err := store.Ingest(ctx, repeated); err != nil {
			t.Fatalf("ingest repeated same-domain DNS resolution %d: %v", index, err)
		}
	}
	multiDomainFlow := makeEvent("flow-client-a-multiple-domains", clientAResolution.Source.MAC, clientAResolution.Source.IP, sharedAddress, 51005, 443, baseTime.Add(32*time.Second), nil)
	multiDomainFlow.Transport = "tcp"
	multiDomainResult, err := store.Ingest(ctx, multiDomainFlow)
	if err != nil {
		t.Fatalf("ingest multiple-domain flow: %v", err)
	}
	var alternatives, selected, shared int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE selected),count(*) FILTER (WHERE shared_destination) FROM domain_attribution_evidence WHERE event_id=$1`, multiDomainFlow.EventID).Scan(&alternatives, &selected, &shared); err != nil || alternatives != 2 || selected != 0 || shared != 2 {
		t.Fatalf("multiple-domain attribution alternatives=%d selected=%d shared=%d err=%v", alternatives, selected, shared, err)
	}
	var copiedAlphaResolution time.Time
	if err := store.Pool().QueryRow(ctx, `SELECT resolution_time FROM domain_attribution_evidence WHERE event_id=$1 AND normalized_domain='alpha.example.test'`, multiDomainFlow.EventID).Scan(&copiedAlphaResolution); err != nil || !copiedAlphaResolution.Equal(latestRepeatedResolution) {
		t.Fatalf("copied alpha resolution=%s want=%s err=%v", copiedAlphaResolution, latestRepeatedResolution, err)
	}
	ambiguousPage, err := store.ListFlows(ctx, storage.ListOptions{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	var ambiguous *contracts.Flow
	for index := range ambiguousPage.Items {
		if ambiguousPage.Items[index].ID == multiDomainResult.FlowID {
			ambiguous = &ambiguousPage.Items[index]
			break
		}
	}
	if ambiguous == nil || ambiguous.AttributionStatus != "ambiguous" || ambiguous.AttributionCandidates != 2 || len(ambiguous.Responder.Domains) != 0 {
		t.Fatalf("ambiguous flow=%+v", ambiguous)
	}
	for index := 0; index < 10; index++ {
		domain := fmt.Sprintf("overflow-%02d.example.test", index)
		if _, err := store.Pool().Exec(ctx, `INSERT INTO domain_attribution_evidence(
			id,flow_id,sensor_id,client_ip,observed_domain,normalized_domain,public_suffix,registrable_domain,resolved_ip,flow_time,attribution_source,confidence,basis,shared_destination)
			VALUES($1,$2,$3,$4,$5,$5,'test','example.test',$6,$7,'client-scoped-dns',0.8,'full distinct evidence regression',true)`,
			fmt.Sprintf("attribution-overflow-%02d", index), multiDomainResult.FlowID, multiDomainFlow.SensorID, multiDomainFlow.Source.IP, domain, sharedAddress, multiDomainFlow.ObservedAt.Add(time.Duration(index+1)*time.Millisecond)); err != nil {
			t.Fatalf("insert overflow attribution %d: %v", index, err)
		}
	}
	fullEvidencePage, err := store.ListFlows(ctx, storage.ListOptions{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for index := range fullEvidencePage.Items {
		if fullEvidencePage.Items[index].ID != multiDomainResult.FlowID {
			continue
		}
		ambiguous = &fullEvidencePage.Items[index]
		break
	}
	if ambiguous == nil || ambiguous.AttributionStatus != "ambiguous" || ambiguous.AttributionCandidates != 8 || !strings.Contains(ambiguous.AttributionReason, "At least eight") || len(ambiguous.Attributions) != 8 {
		t.Fatalf("full-evidence ambiguous flow=%+v", ambiguous)
	}

	expiredFlow := makeEvent("flow-client-a-expired", clientAResolution.Source.MAC, clientAResolution.Source.IP, sharedAddress, 51003, 443, baseTime.Add(73*time.Second), nil)
	expiredFlow.Transport = "tcp"
	if _, err := store.Ingest(ctx, expiredFlow); err != nil {
		t.Fatal(err)
	}
	assertSelectedDomains(expiredFlow.EventID, nil)

	tlsFlow := makeEvent("flow-client-a-tls", clientAResolution.Source.MAC, clientAResolution.Source.IP, sharedAddress, 51004, 443, baseTime.Add(40*time.Second), map[string]any{"tls_server_name": "exact.example.test"})
	tlsFlow.Transport = "tcp"
	tlsFlow.Destination.Hostname = "weaker-adapter.example.test"
	tlsResult, err := store.Ingest(ctx, tlsFlow)
	if err != nil {
		t.Fatal(err)
	}
	assertSelectedDomains(tlsFlow.EventID, []string{"exact.example.test"})
	var tlsSource string
	var tlsConfidence float64
	if err := store.Pool().QueryRow(ctx, `SELECT attribution_source,confidence FROM domain_attribution_evidence WHERE event_id=$1 AND selected`, tlsFlow.EventID).Scan(&tlsSource, &tlsConfidence); err != nil || tlsSource != "tls-or-quic-server-name" || tlsConfidence != 0.99 {
		t.Fatalf("TLS precedence source=%q confidence=%v err=%v", tlsSource, tlsConfidence, err)
	}
	newerTLSFlow := makeEvent("flow-client-a-tls-newer", clientAResolution.Source.MAC, clientAResolution.Source.IP, sharedAddress, 51004, 443, baseTime.Add(41*time.Second), map[string]any{"tls_server_name": "newer-exact.example.test"})
	newerTLSFlow.Transport = "tcp"
	newerTLSResult, err := store.Ingest(ctx, newerTLSFlow)
	if err != nil {
		t.Fatal(err)
	}
	if newerTLSResult.FlowID != tlsResult.FlowID {
		t.Fatalf("newer direct evidence flow=%q want aggregated flow %q", newerTLSResult.FlowID, tlsResult.FlowID)
	}
	assertSelectedDomains(tlsFlow.EventID, nil)
	assertSelectedDomains(newerTLSFlow.EventID, []string{"newer-exact.example.test"})
	newestEndpointFlow := makeEvent("flow-client-a-endpoint-newest", clientAResolution.Source.MAC, clientAResolution.Source.IP, sharedAddress, 51004, 443, baseTime.Add(42*time.Second), nil)
	newestEndpointFlow.Transport = "tcp"
	newestEndpointFlow.Destination.Hostname = "newest-weaker.example.test"
	newestEndpointResult, err := store.Ingest(ctx, newestEndpointFlow)
	if err != nil {
		t.Fatal(err)
	}
	if newestEndpointResult.FlowID != tlsResult.FlowID {
		t.Fatalf("newer endpoint evidence flow=%q want aggregated flow %q", newestEndpointResult.FlowID, tlsResult.FlowID)
	}
	assertSelectedDomains(newestEndpointFlow.EventID, nil)
	assertSelectedDomains(newerTLSFlow.EventID, []string{"newer-exact.example.test"})

	ipv6Resolution := makeEvent("dns-client-v6", "02:00:00:00:50:0c", "fd00::10", "fd00::1", 52001, 53, baseTime, map[string]any{"dns_question": "ipv6.example.test", "dns_question_type": "AAAA", "dns_resolutions": []map[string]any{{"domain": "ipv6.example.test", "address": "2001:db8::77", "ttl": 120}}})
	ipv6Resolution.IPVersion = 6
	if _, err := store.Ingest(ctx, ipv6Resolution); err != nil {
		t.Fatal(err)
	}
	ipv6Flow := makeEvent("flow-client-v6", ipv6Resolution.Source.MAC, ipv6Resolution.Source.IP, "2001:db8::77", 52002, 443, baseTime.Add(time.Minute), nil)
	ipv6Flow.IPVersion = 6
	ipv6Flow.Transport = "tcp"
	if _, err := store.Ingest(ctx, ipv6Flow); err != nil {
		t.Fatal(err)
	}
	assertSelectedDomains(ipv6Flow.EventID, []string{"ipv6.example.test"})

	flowPage, err := store.ListFlows(ctx, storage.ListOptions{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	assertHydratedDomains := func(initiatorPort uint16, want []string) {
		t.Helper()
		for _, flow := range flowPage.Items {
			if flow.InitiatorPort != initiatorPort {
				continue
			}
			if strings.Join(flow.Responder.Domains, ",") != strings.Join(want, ",") {
				t.Fatalf("flow port %d responder domains=%v want=%v attributions=%+v", initiatorPort, flow.Responder.Domains, want, flow.Attributions)
			}
			return
		}
		t.Fatalf("flow with initiator port %d not found", initiatorPort)
	}
	assertHydratedDomains(51001, []string{"alpha.example.test"})
	assertHydratedDomains(51002, []string{"bravo.example.test"})
	assertHydratedDomains(51005, nil)
	assertHydratedDomains(51003, nil)
	assertHydratedDomains(51004, []string{"newer-exact.example.test"})
	assertHydratedDomains(52002, []string{"ipv6.example.test"})
	if results, err := store.Search(ctx, "2001:db8::77", 20); err != nil || len(results) == 0 {
		t.Fatalf("IPv6 global search results=%+v err=%v", results, err)
	}

	duplicate, err := store.Ingest(ctx, clientAFlow)
	if err != nil || !duplicate.Duplicate {
		t.Fatalf("attribution replay=%+v err=%v", duplicate, err)
	}
	var copiedRows int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM domain_attribution_evidence WHERE event_id=$1`, clientAFlow.EventID).Scan(&copiedRows); err != nil || copiedRows != 1 {
		t.Fatalf("attribution replay rows=%d err=%v", copiedRows, err)
	}
}

func cloneMetadata(source map[string]any) map[string]any {
	clone := make(map[string]any, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}
