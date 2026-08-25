package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestV13ReenrichmentClearsRemovedMatchesAndRecomputesManagedSuffix(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	cloudPath := filepath.Join(directory, "cloud.json")
	suffixPath := filepath.Join(directory, "public_suffix_list.dat")
	writeCloud := func(version, awsPrefix string) {
		t.Helper()
		document := `{"format":"overwatch-cloud-ranges-v1","version":"` + version + `","prefixes":[` +
			`{"prefix":"` + awsPrefix + `","provider":"aws"},` +
			`{"prefix":"198.51.100.0/24","provider":"azure"},` +
			`{"prefix":"192.0.2.0/24","provider":"gcp"},` +
			`{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
		if err := os.WriteFile(cloudPath, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCloud("fixture-v1", "203.0.113.0/24")
	if err := os.WriteFile(suffixPath, []byte("test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Enrichment{
		CloudRanges:     config.DatasetFile{Path: cloudPath},
		PublicSuffix:    config.DatasetFile{Path: suffixPath},
		MaxDatasetBytes: 1 << 20,
	}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	event := contracts.Event{
		SchemaVersion: contracts.SchemaVersion,
		EventID:       "event-reenrichment-fixture", IdempotencyKey: "reenrichment:fixture",
		SensorID: "sensor-reenrichment", Kind: contracts.EventNetworkObservation,
		ObservedAt: time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC),
		Interface:  "en0", IPVersion: 4, Transport: "tcp",
		Source:      contracts.Endpoint{MAC: "02:00:00:00:00:13", IP: "192.168.50.13", Port: 51000},
		Destination: contracts.Endpoint{IP: "203.0.113.13", Port: 443},
		Packets:     1, Bytes: 128, Direction: "outbound", Observation: "fixture",
		Evidence: []contracts.Evidence{{ID: "reenrichment-evidence", Source: "fixture", Summary: "bounded re-enrichment fixture", Confidence: 1}},
		Metadata: map[string]any{
			"tls_server_name": "api.edge.example.test",
			"ja4":             "t13d1516h2_fixture_reenrich",
			"process_path":    "/Applications/Fixture Agent.app/Contents/MacOS/fixture-agent",
		},
	}
	result, err := store.Ingest(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	var provider, registrable string
	if err := store.Pool().QueryRow(ctx, `SELECT cloud_provider FROM flow_enrichments WHERE flow_id=$1`, result.FlowID).Scan(&provider); err != nil || provider != "aws" {
		t.Fatalf("initial provider=%q err=%v", provider, err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT registrable_domain FROM domain_attribution_evidence WHERE event_id=$1 AND selected`, event.EventID).Scan(&registrable); err != nil || registrable != "example.test" {
		t.Fatalf("initial registrable=%q err=%v", registrable, err)
	}

	writeCloud("fixture-v2-with-a-longer-version", "203.0.114.0/24")
	if err := os.WriteFile(suffixPath, []byte("test\n*.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	cursor := ""
	totalClearedFlows := 0
	for batch := 0; batch < 10; batch++ {
		batchResult, err := store.ReenrichHistory(ctx, cursor, 1)
		if err != nil {
			t.Fatal(err)
		}
		if batchResult.Complete {
			totalClearedFlows += batchResult.ClearedFlows
			break
		}
		totalClearedFlows += batchResult.ClearedFlows
		cursor = batchResult.NextCursor
		if batch == 9 {
			t.Fatal("bounded re-enrichment did not complete")
		}
	}
	var endpoint, clearedProvider string
	if err := store.Pool().QueryRow(ctx, `SELECT host(enrichment_endpoint_ip),cloud_provider FROM flow_enrichments WHERE flow_id=$1`, result.FlowID).Scan(&endpoint, &clearedProvider); err != nil || endpoint != "203.0.113.13" || clearedProvider != "" {
		t.Fatalf("cleared enrichment endpoint=%q provider=%q err=%v", endpoint, clearedProvider, err)
	}
	if totalClearedFlows != 1 {
		t.Fatalf("cleared flow counter=%d want=1", totalClearedFlows)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT registrable_domain FROM domain_attribution_evidence WHERE event_id=$1 AND selected`, event.EventID).Scan(&registrable); err != nil || registrable != "api.edge.example.test" {
		t.Fatalf("re-enriched registrable=%q err=%v", registrable, err)
	}
	var searchTerms string
	if err := store.Pool().QueryRow(ctx, `SELECT terms FROM search_entries WHERE resource_type='flow' AND resource_id=$1`, result.FlowID).Scan(&searchTerms); err != nil || strings.Contains(strings.ToLower(searchTerms), "aws") || !strings.Contains(searchTerms, "t13d1516h2_fixture_reenrich") || !strings.Contains(searchTerms, "fixture-agent") {
		t.Fatalf("stale flow search terms=%q err=%v", searchTerms, err)
	}
}

func TestV13ReenrichmentCursorResumesAcrossProcessesAndRejectsDatasetChange(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	cloudPath := filepath.Join(directory, "cloud.json")
	writeReenrichmentCloudFixture(t, cloudPath, "digest-v1", "203.0.113.0/24")
	cfg := config.Enrichment{CloudRanges: config.DatasetFile{Path: cloudPath, Source: "fixture"}, MaxDatasetBytes: 1 << 20}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	for index, destination := range []string{"203.0.113.31", "203.0.113.32"} {
		event := reenrichmentNetworkEvent(index, destination, "00:10:20:30:40:50")
		if _, err := store.Ingest(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	first, err := store.ReenrichHistory(ctx, "", 1)
	if err != nil || first.NextCursor == "" || first.Complete {
		t.Fatalf("first batch=%+v err=%v", first, err)
	}

	second, err := Open(ctx, config.Database{URL: store.Pool().Config().ConnString(), MaxConnections: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := second.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	if second.LocalEnrichmentDigest() != store.LocalEnrichmentDigest() {
		t.Fatalf("fresh process digest=%q want=%q", second.LocalEnrichmentDigest(), store.LocalEnrichmentDigest())
	}
	if second.LocalEnrichmentActivationOrder() != store.LocalEnrichmentActivationOrder() {
		t.Fatalf("fresh process activation order=%d want reused %d", second.LocalEnrichmentActivationOrder(), store.LocalEnrichmentActivationOrder())
	}
	resumed, err := second.ReenrichHistory(ctx, first.NextCursor, 1)
	if err != nil || resumed.ActiveDatasetDigest != first.ActiveDatasetDigest {
		t.Fatalf("fresh-process resume=%+v err=%v", resumed, err)
	}

	writeReenrichmentCloudFixture(t, cloudPath, "digest-v2", "203.0.114.0/24")
	if err := second.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := second.ReenrichHistory(ctx, first.NextCursor, 1); !errors.Is(err, ErrReenrichmentDatasetChanged) {
		t.Fatalf("dataset mismatch error=%v", err)
	}
}

func TestV13ReenrichmentFixedBoundsDoNotSkipPreexistingUUIDOrderedRows(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	cloudPath := filepath.Join(directory, "cloud.json")
	writeReenrichmentCloudFixture(t, cloudPath, "bounds-v1", "203.0.113.0/24")
	if err := store.ConfigureLocalEnrichment(config.Enrichment{CloudRanges: config.DatasetFile{Path: cloudPath}, MaxDatasetBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-bounds','sensor-bounds')`); err != nil {
		t.Fatal(err)
	}
	insertReenrichmentFlow(t, store, ctx, "flow-100", "203.0.113.100", false)
	insertReenrichmentFlow(t, store, ctx, "flow-300", "203.0.113.30", false)
	first, err := store.ReenrichHistory(ctx, "", 1)
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first batch=%+v err=%v", first, err)
	}
	state, err := parseReenrichmentCursor(first.NextCursor)
	if err != nil || state.FlowUpper != "flow-300" || state.After != "flow-100" {
		t.Fatalf("captured cursor=%+v err=%v", state, err)
	}
	insertReenrichmentFlow(t, store, ctx, "flow-050", "203.0.113.50", false)
	insertReenrichmentFlow(t, store, ctx, "flow-200", "203.0.113.20", false)
	insertReenrichmentFlow(t, store, ctx, "flow-999", "203.0.113.99", false)
	runReenrichmentToComplete(t, store, ctx, first.NextCursor, 1)
	var endpoint string
	if err := store.Pool().QueryRow(ctx, `SELECT host(enrichment_endpoint_ip) FROM flow_enrichments WHERE flow_id='flow-300'`).Scan(&endpoint); err != nil || endpoint != "203.0.113.30" {
		t.Fatalf("preexisting upper-bound flow endpoint=%q err=%v", endpoint, err)
	}
	var outsideRows int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM flow_enrichments WHERE flow_id='flow-999'`).Scan(&outsideRows); err != nil || outsideRows != 0 {
		t.Fatalf("post-capture upper flow was processed rows=%d err=%v", outsideRows, err)
	}
}

func TestV13ReenrichmentUsesIPv6ProvenanceAndPreservesUnreliableLegacyRows(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	cloudPath := filepath.Join(directory, "cloud.json")
	writeReenrichmentCloudFixture(t, cloudPath, "ipv6-v1", "203.0.113.0/24")
	if err := store.ConfigureLocalEnrichment(config.Enrichment{CloudRanges: config.DatasetFile{Path: cloudPath}, MaxDatasetBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-bounds','sensor-bounds')`); err != nil {
		t.Fatal(err)
	}
	insertReenrichmentIPv6Flow(t, store, ctx, "flow-v6-reliable", false)
	insertReenrichmentIPv6Flow(t, store, ctx, "flow-v6-unreliable", true)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flow_enrichments(flow_id,cloud_provider,source_dataset,dataset_version,confidence,match_basis)
		VALUES('flow-v6-unreliable','legacy-stale','legacy','legacy',0.5,'legacy inferred endpoint')`); err != nil {
		t.Fatal(err)
	}
	runReenrichmentToComplete(t, store, ctx, "", MaxReenrichmentBatch)
	var endpoint, provider string
	if err := store.Pool().QueryRow(ctx, `SELECT host(enrichment_endpoint_ip),cloud_provider FROM flow_enrichments WHERE flow_id='flow-v6-reliable'`).Scan(&endpoint, &provider); err != nil || endpoint != "2001:db8::44" || provider != "cloudflare" {
		t.Fatalf("reliable IPv6 endpoint=%q provider=%q err=%v", endpoint, provider, err)
	}
	var legacyEndpoint *string
	if err := store.Pool().QueryRow(ctx, `SELECT host(enrichment_endpoint_ip),cloud_provider FROM flow_enrichments WHERE flow_id='flow-v6-unreliable'`).Scan(&legacyEndpoint, &provider); err != nil || legacyEndpoint != nil || provider != "legacy-stale" {
		t.Fatalf("unreliable legacy endpoint=%v provider=%q err=%v", legacyEndpoint, provider, err)
	}
}

func TestV13ReenrichmentReplacesOnlyLocalOUIVendorAndRebuildsSearch(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	ouiPath := filepath.Join(directory, "oui.csv")
	writeOUI := func(prefix, vendor string) {
		t.Helper()
		if err := os.WriteFile(ouiPath, []byte("Registry,Assignment,Organization Name\nMA-L,"+prefix+","+vendor+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeOUI("001122", "Old OUI Vendor")
	cfg := config.Enrichment{OUI: config.DatasetFile{Path: ouiPath, Source: "fixture OUI"}, MaxDatasetBytes: 1 << 20}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	localEvent := reenrichmentNetworkEvent(101, "203.0.113.101", "00:11:22:33:44:55")
	localResult, err := store.Ingest(ctx, localEvent)
	if err != nil {
		t.Fatal(err)
	}
	observedEvent := reenrichmentNetworkEvent(102, "203.0.113.102", "00:11:22:33:44:66")
	observedEvent.Source.IP = "192.168.50.102"
	observedEvent.Metadata["vendor"] = "Observed Vendor"
	observedResult, err := store.Ingest(ctx, observedEvent)
	if err != nil {
		t.Fatal(err)
	}
	var localSource, observedSource string
	if err := store.Pool().QueryRow(ctx, `SELECT vendor_source FROM assets WHERE id=$1`, localResult.AssetID).Scan(&localSource); err != nil || localSource != "local-oui" {
		t.Fatalf("local vendor source=%q err=%v", localSource, err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT vendor_source FROM assets WHERE id=$1`, observedResult.AssetID).Scan(&observedSource); err != nil || observedSource != "observation" {
		t.Fatalf("observed vendor source=%q err=%v", observedSource, err)
	}

	writeOUI("001122", "New OUI Vendor")
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	result := runReenrichmentToComplete(t, store, ctx, "", MaxReenrichmentBatch)
	if result.UpdatedAssets != 1 || result.ClearedAssets != 0 {
		t.Fatalf("OUI replacement counters=%+v", result)
	}
	var vendor, terms string
	if err := store.Pool().QueryRow(ctx, `SELECT vendor FROM assets WHERE id=$1`, localResult.AssetID).Scan(&vendor); err != nil || vendor != "New OUI Vendor" {
		t.Fatalf("replaced local vendor=%q err=%v", vendor, err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT terms FROM search_entries WHERE resource_type='asset' AND resource_id=$1`, localResult.AssetID).Scan(&terms); err != nil || !strings.Contains(terms, "New OUI Vendor") || strings.Contains(terms, "Old OUI Vendor") {
		t.Fatalf("rebuilt asset search terms=%q err=%v", terms, err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT vendor FROM assets WHERE id=$1`, observedResult.AssetID).Scan(&vendor); err != nil || vendor != "Observed Vendor" {
		t.Fatalf("non-OUI vendor changed=%q err=%v", vendor, err)
	}
	unchanged := runReenrichmentToComplete(t, store, ctx, "", MaxReenrichmentBatch)
	if unchanged.UpdatedAssets != 0 || unchanged.ClearedAssets != 0 {
		t.Fatalf("unchanged OUI counters=%+v", unchanged)
	}

	writeOUI("AABBCC", "Unrelated Vendor")
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	cleared := runReenrichmentToComplete(t, store, ctx, "", MaxReenrichmentBatch)
	if cleared.ClearedAssets != 1 {
		t.Fatalf("OUI clear counters=%+v", cleared)
	}
	var nullableVendor *string
	if err := store.Pool().QueryRow(ctx, `SELECT vendor FROM assets WHERE id=$1`, localResult.AssetID).Scan(&nullableVendor); err != nil || nullableVendor != nil {
		t.Fatalf("cleared local vendor=%v err=%v", nullableVendor, err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT terms FROM search_entries WHERE resource_type='asset' AND resource_id=$1`, localResult.AssetID).Scan(&terms); err != nil || strings.Contains(terms, "New OUI Vendor") {
		t.Fatalf("stale cleared vendor search terms=%q err=%v", terms, err)
	}
}

func TestV13ReenrichmentSearchRebuildUsesTupleIndexesWithLargeUnrelatedHistory(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-reenrich-plan','Re-enrichment plan fixture')`); err != nil {
		t.Fatal(err)
	}
	observedAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flows(
		id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,
		direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port,initiator_inferred)
		VALUES('flow-reenrich-plan','flow-reenrich-plan','sensor-reenrich-plan',4,'tcp','192.168.50.10',50000,
			'203.0.113.10',443,'outbound',$1,$1,'192.168.50.10',50000,'203.0.113.10',443,false)`, observedAt); err != nil {
		t.Fatal(err)
	}
	const unrelatedRows = 50_000
	if _, err := store.Pool().Exec(ctx, `INSERT INTO observations(
		event_id,idempotency_key,schema_version,sensor_id,kind,observed_at,transport,source_ip,destination_ip,observation_source,evidence)
		SELECT 'reenrich-plan-observation-'||item,'reenrich-plan-observation-idem-'||item,1,'sensor-reenrich-plan',
			'network.observation',$1,'tcp','192.0.2.1','198.51.100.1','plan-fixture','[]'::jsonb
		FROM generate_series(1,$2) AS item`, observedAt, unrelatedRows); err != nil {
		t.Fatal(err)
	}
	// Put the large JA4 history on the exact endpoint tuple but strictly after
	// the historical flow. The overlap lookup must exclude these rows in the
	// interval index rather than walking all 50k and filtering on first_seen.
	if _, err := store.Pool().Exec(ctx, `INSERT INTO ja4_observations(
		id,ja4,sensor_id,source_ip,destination_ip,evidence_source,first_seen,last_seen)
		SELECT 'reenrich-plan-ja4-'||item,'t13d1516h2_plan_future_'||item,'sensor-reenrich-plan',
			'192.168.50.10','203.0.113.10','plan-fixture',
			$1::timestamptz+interval '1 day'+item*interval '1 microsecond',
			$1::timestamptz+interval '1 day'+item*interval '1 microsecond'
		FROM generate_series(1,$2) AS item`, observedAt, unrelatedRows); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO ja4_observations(
		id,ja4,sensor_id,source_ip,destination_ip,evidence_source,first_seen,last_seen) VALUES
		('reenrich-plan-ja4-forward','t13d1516h2_plan_forward','sensor-reenrich-plan',
			'192.168.50.10','203.0.113.10','plan-fixture',$1,$1),
		('reenrich-plan-ja4-reverse','t13d1516h2_plan_reverse','sensor-reenrich-plan',
			'203.0.113.10','192.168.50.10','plan-fixture',$1,$1)`, observedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `ANALYZE observations,ja4_observations`); err != nil {
		t.Fatal(err)
	}
	plan := explainPlan(t, ctx, store, rebuildFlowSearchEntrySQL, "flow-reenrich-plan")
	t.Logf("large unrelated-history re-enrichment search plan:\n%s", plan)
	for _, index := range []string{"observations_search_tuple_time_idx", "ja4_search_tuple_interval_idx"} {
		if !strings.Contains(plan, index) {
			t.Fatalf("re-enrichment search rebuild did not use %s:\n%s", index, plan)
		}
	}
	for _, sequential := range []string{"Seq Scan on observations", "Seq Scan on ja4_observations"} {
		if strings.Contains(plan, sequential) {
			t.Fatalf("re-enrichment search rebuild regressed to %s:\n%s", sequential, plan)
		}
	}
	if strings.Contains(plan, "ja4_asset_time_idx") {
		t.Fatalf("re-enrichment search rebuild walked the unrelated JA4 time index:\n%s", plan)
	}
	if strings.Contains(plan, "Rows Removed by Filter: 50000") {
		t.Fatalf("re-enrichment search rebuild filtered the 50k non-overlapping same-tuple JA4 rows after index lookup:\n%s", plan)
	}
	var terms string
	if err := store.Pool().QueryRow(ctx, `SELECT terms FROM search_entries
		WHERE resource_type='flow' AND resource_id='flow-reenrich-plan'`).Scan(&terms); err != nil {
		t.Fatal(err)
	}
	for _, fingerprint := range []string{"t13d1516h2_plan_forward", "t13d1516h2_plan_reverse"} {
		if !strings.Contains(terms, fingerprint) {
			t.Fatalf("search terms omitted directional JA4 fingerprint %q: %q", fingerprint, terms)
		}
	}
	if strings.Contains(terms, "t13d1516h2_plan_future_") {
		t.Fatalf("search terms included a non-overlapping future JA4 fingerprint: %q", terms)
	}
}

func writeReenrichmentCloudFixture(t *testing.T, path, version, awsPrefix string) {
	t.Helper()
	document := `{"format":"overwatch-cloud-ranges-v1","version":"` + version + `","prefixes":[` +
		`{"prefix":"` + awsPrefix + `","provider":"aws"},` +
		`{"prefix":"198.51.100.0/24","provider":"azure"},` +
		`{"prefix":"192.0.2.0/24","provider":"gcp"},` +
		`{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
}

func reenrichmentNetworkEvent(index int, destination, mac string) contracts.Event {
	return contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        fmt.Sprintf("event-reenrich-%d", index),
		IdempotencyKey: fmt.Sprintf("reenrich:%d", index),
		SensorID:       "sensor-reenrich-fixture", Kind: contracts.EventNetworkObservation,
		ObservedAt: time.Date(2026, 8, 25, 12, index%60, 0, 0, time.UTC),
		Interface:  "en0", IPVersion: 4, Transport: "tcp",
		Source:      contracts.Endpoint{MAC: mac, IP: fmt.Sprintf("192.168.50.%d", 10+index%200), Port: uint16(50000 + index%1000)},
		Destination: contracts.Endpoint{IP: destination, Port: 443},
		Packets:     1, Bytes: 128, Direction: "outbound", Observation: "fixture",
		Evidence: []contracts.Evidence{{ID: fmt.Sprintf("evidence-%d", index), Source: "fixture", Summary: "re-enrichment fixture", Confidence: 1}},
		Metadata: map[string]any{},
	}
}

func insertReenrichmentFlow(t *testing.T, store *Store, ctx context.Context, id, remoteIP string, inferred bool) {
	t.Helper()
	observedAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port,initiator_inferred)
		VALUES($1,$1,'sensor-bounds',4,'tcp','192.168.50.10',50000,$2,443,'outbound',$3,$3,'192.168.50.10',50000,$2,443,$4)`, id, remoteIP, observedAt, inferred); err != nil {
		t.Fatal(err)
	}
}

func insertReenrichmentIPv6Flow(t *testing.T, store *Store, ctx context.Context, id string, inferred bool) {
	t.Helper()
	observedAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port,initiator_inferred)
		VALUES($1,$1,'sensor-bounds',6,'tcp','fd00::10',50000,'2001:db8::44',443,'outbound',$2,$2,'fd00::10',50000,'2001:db8::44',443,$3)`, id, observedAt, inferred); err != nil {
		t.Fatal(err)
	}
}

func runReenrichmentToComplete(t *testing.T, store *Store, ctx context.Context, cursor string, limit int) ReenrichmentResult {
	t.Helper()
	total := ReenrichmentResult{}
	for batch := 0; batch < 100; batch++ {
		result, err := store.ReenrichHistory(ctx, cursor, limit)
		if err != nil {
			t.Fatal(err)
		}
		total.ExaminedFlows += result.ExaminedFlows
		total.UpdatedFlows += result.UpdatedFlows
		total.ClearedFlows += result.ClearedFlows
		total.UpdatedDomains += result.UpdatedDomains
		total.ExaminedAssets += result.ExaminedAssets
		total.UpdatedAssets += result.UpdatedAssets
		total.ClearedAssets += result.ClearedAssets
		total.ActiveGeneration = result.ActiveGeneration
		total.ActiveDatasetDigest = result.ActiveDatasetDigest
		if result.Complete {
			total.Complete = true
			return total
		}
		cursor = result.NextCursor
	}
	t.Fatal("re-enrichment did not complete within 100 batches")
	return total
}
