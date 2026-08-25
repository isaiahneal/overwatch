package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestV13LocalEnrichmentActivationConvergesAcrossProcesses(t *testing.T) {
	first, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, first.Pool()); err != nil {
		t.Fatal(err)
	}
	second := openFreshIntegrationStore(t, ctx, first)
	third := openFreshIntegrationStore(t, ctx, first)
	fourth := openFreshIntegrationStore(t, ctx, first)
	fifth := openFreshIntegrationStore(t, ctx, first)

	cfgA := writeActivationDatasetFixture(t, filepath.Join(t.TempDir(), "a"), "A")
	cfgB := writeActivationDatasetFixture(t, filepath.Join(t.TempDir(), "b"), "B")
	if err := first.ConfigureLocalEnrichment(cfgA); err != nil {
		t.Fatal(err)
	}
	if got := first.LocalEnrichmentActivationOrder(); got != 1 {
		t.Fatalf("first activation order=%d want=1", got)
	}
	if err := second.ConfigureLocalEnrichment(cfgA); err != nil {
		t.Fatal(err)
	}
	if got := second.LocalEnrichmentActivationOrder(); got != 1 {
		t.Fatalf("fresh same-digest activation order=%d want=1", got)
	}
	if err := second.ConfigureLocalEnrichment(cfgB); err != nil {
		t.Fatal(err)
	}
	if got := second.LocalEnrichmentActivationOrder(); got != 2 {
		t.Fatalf("different-digest activation order=%d want=2", got)
	}
	if err := third.ConfigureLocalEnrichment(cfgA); err != nil {
		t.Fatal(err)
	}
	if got := third.LocalEnrichmentActivationOrder(); got != 3 {
		t.Fatalf("deliberate rollback activation order=%d want=3", got)
	}

	localGeneration := first.LocalEnrichmentGeneration()
	if err := first.ConfigureLocalEnrichment(cfgA); err != nil {
		t.Fatal(err)
	}
	if got := first.LocalEnrichmentActivationOrder(); got != 3 {
		t.Fatalf("unchanged in-process activation did not resynchronize: got=%d want=3", got)
	}
	if got := first.LocalEnrichmentGeneration(); got != localGeneration {
		t.Fatalf("activation resynchronization advanced process generation: got=%d want=%d", got, localGeneration)
	}

	start := make(chan struct{})
	errorsByProcess := make(chan error, 2)
	var wait sync.WaitGroup
	for _, store := range []*Store{fourth, fifth} {
		store := store
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			errorsByProcess <- store.ConfigureLocalEnrichment(cfgB)
		}()
	}
	close(start)
	wait.Wait()
	close(errorsByProcess)
	for err := range errorsByProcess {
		if err != nil {
			t.Fatal(err)
		}
	}
	if fourth.LocalEnrichmentActivationOrder() != 4 || fifth.LocalEnrichmentActivationOrder() != 4 {
		t.Fatalf("concurrent same-digest activations did not converge: fourth=%d fifth=%d",
			fourth.LocalEnrichmentActivationOrder(), fifth.LocalEnrichmentActivationOrder())
	}
	var databaseOrder int64
	var databaseDigest string
	if err := first.Pool().QueryRow(ctx, `SELECT activation_order,dataset_digest FROM local_enrichment_activation_state WHERE singleton`).Scan(&databaseOrder, &databaseDigest); err != nil {
		t.Fatal(err)
	}
	if databaseOrder != 4 || databaseDigest != fourth.LocalEnrichmentDigest() || databaseDigest != fifth.LocalEnrichmentDigest() {
		t.Fatalf("database activation order=%d digest=%q fourth=%q fifth=%q", databaseOrder, databaseDigest, fourth.LocalEnrichmentDigest(), fifth.LocalEnrichmentDigest())
	}
}

func TestV13StaleLocalEnrichmentCannotOverwriteNewerProcessAfterLockWait(t *testing.T) {
	server, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, server.Pool()); err != nil {
		t.Fatal(err)
	}
	cli := openFreshIntegrationStore(t, ctx, server)
	cfgA := writeActivationDatasetFixture(t, filepath.Join(t.TempDir(), "a"), "A")
	cfgB := writeActivationDatasetFixture(t, filepath.Join(t.TempDir(), "b"), "B")
	if err := server.ConfigureLocalEnrichment(cfgA); err != nil {
		t.Fatal(err)
	}
	baseTime := time.Date(2026, 8, 25, 16, 0, 0, 0, time.UTC)
	initial := activationFreshnessEvent("initial", baseTime)
	initialResult, err := server.Ingest(ctx, initial)
	if err != nil {
		t.Fatal(err)
	}
	if server.LocalEnrichmentActivationOrder() != 1 {
		t.Fatalf("server activation order=%d want=1", server.LocalEnrichmentActivationOrder())
	}

	if err := cli.ConfigureLocalEnrichment(cfgB); err != nil {
		t.Fatal(err)
	}
	if cli.LocalEnrichmentActivationOrder() != 2 {
		t.Fatalf("CLI activation order=%d want=2", cli.LocalEnrichmentActivationOrder())
	}
	resultB := runReenrichmentToComplete(t, cli, ctx, "", MaxReenrichmentBatch)
	if resultB.ActiveGeneration != 2 {
		t.Fatalf("re-enrichment active database generation=%d want=2", resultB.ActiveGeneration)
	}
	assertActivationDerivedState(t, ctx, server, initialResult.FlowID, initialResult.AssetID, initial.EventID,
		"activation-B", "Cloud Service B", "OUI Vendor B", "host.api.edge.fresh.test", 2)

	// Hold the singleton row exclusively so the stale server's transaction must
	// wait before validating its process activation. Once the lock is released,
	// the database-current B order must win at every derived mutation surface.
	blocker, err := cli.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lockedOrder int64
	if err := blocker.QueryRow(ctx, `SELECT activation_order FROM local_enrichment_activation_state WHERE singleton FOR UPDATE`).Scan(&lockedOrder); err != nil {
		_ = blocker.Rollback(ctx)
		t.Fatal(err)
	}
	if lockedOrder != 2 {
		_ = blocker.Rollback(ctx)
		t.Fatalf("blocked activation order=%d want=2", lockedOrder)
	}
	stale := activationFreshnessEvent("stale-after-b", baseTime.Add(time.Minute))
	stale.Metadata["normal_marker"] = "preserved"
	stale.Metadata["dns_question"] = activationTunnelDomain()
	type ingestOutcome struct {
		result storageIngestIdentity
		err    error
	}
	done := make(chan ingestOutcome, 1)
	go func() {
		result, ingestErr := server.Ingest(ctx, stale)
		done <- ingestOutcome{result: storageIngestIdentity{flowID: result.FlowID, assetID: result.AssetID}, err: ingestErr}
	}()
	waitForActivationLockWait(t, ctx, cli)
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var staleOutcome ingestOutcome
	select {
	case staleOutcome = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stale ingestion did not finish after activation lock release")
	}
	if staleOutcome.err != nil {
		t.Fatal(staleOutcome.err)
	}
	if staleOutcome.result.flowID != initialResult.FlowID || staleOutcome.result.assetID != initialResult.AssetID {
		t.Fatalf("stale normal observation did not aggregate: result=%+v initial_flow=%q initial_asset=%q", staleOutcome.result, initialResult.FlowID, initialResult.AssetID)
	}
	assertActivationDerivedState(t, ctx, server, initialResult.FlowID, initialResult.AssetID, initial.EventID,
		"activation-B", "Cloud Service B", "OUI Vendor B", "host.api.edge.fresh.test", 2)

	var staleMetadata map[string]any
	if err := server.Pool().QueryRow(ctx, `SELECT metadata FROM observations WHERE event_id=$1`, stale.EventID).Scan(&staleMetadata); err != nil {
		t.Fatal(err)
	}
	if staleMetadata["normal_marker"] != "preserved" {
		t.Fatalf("normal stale-process observation metadata was not retained: %v", staleMetadata)
	}
	for _, key := range []string{"cloud_provider", "cloud_service", "cloud_dataset_version", "oui_vendor", "oui_prefix"} {
		if _, present := staleMetadata[key]; present {
			t.Fatalf("stale observation published local-derived metadata %q: %v", key, staleMetadata)
		}
	}
	var suffix, registrable, subdomain string
	var pslActivation int64
	if err := server.Pool().QueryRow(ctx, `SELECT public_suffix,registrable_domain,subdomain,managed_psl_activation
		FROM domain_attribution_evidence WHERE event_id=$1 AND attribution_source='tls-or-quic-server-name'`, stale.EventID).Scan(&suffix, &registrable, &subdomain, &pslActivation); err != nil {
		t.Fatal(err)
	}
	if suffix != "" || registrable != "" || subdomain != "" || pslActivation != 0 {
		t.Fatalf("stale managed PSL fields=(%q,%q,%q,%d) want blank/0", suffix, registrable, subdomain, pslActivation)
	}
	var baselineJSON []byte
	if err := server.Pool().QueryRow(ctx, `SELECT state FROM behavioral_baselines WHERE asset_id=$1 AND dimension='registrable-domains'`, initialResult.AssetID).Scan(&baselineJSON); err != nil {
		t.Fatal(err)
	}
	var baseline baselineState
	if err := json.Unmarshal(baselineJSON, &baseline); err != nil {
		t.Fatal(err)
	}
	if baseline.Values["api.edge.fresh.test"] != 1 || baseline.Values["fresh.test"] != 1 || baseline.Values["host.api.edge.fresh.test"] != 0 {
		t.Fatalf("stale managed PSL leaked into baseline values: %v", baseline.Values)
	}
	var tunnelKey string
	if err := server.Pool().QueryRow(ctx, `SELECT dedup_key FROM detections WHERE rule_id='network.dns_tunnel_pattern' AND metadata->>'sensor_id'=$1`, stale.SensorID).Scan(&tunnelKey); err != nil {
		t.Fatal(err)
	}
	wantTunnelKey := "network.dns_tunnel_pattern:" + stale.SensorID + ":fresh.test"
	if tunnelKey != wantTunnelKey {
		t.Fatalf("stale managed PSL detection key=%q want legacy-safe %q", tunnelKey, wantTunnelKey)
	}
	if _, err := server.ReenrichHistory(ctx, "", MaxReenrichmentBatch); !errors.Is(err, ErrReenrichmentDatasetChanged) {
		t.Fatalf("stale server re-enrichment error=%v", err)
	}

	// The server's later reload of the already-current B bytes reuses order 2
	// and is then allowed to publish B-derived fields normally.
	if err := server.ConfigureLocalEnrichment(cfgB); err != nil {
		t.Fatal(err)
	}
	if server.LocalEnrichmentActivationOrder() != 2 {
		t.Fatalf("later server B activation order=%d want reused 2", server.LocalEnrichmentActivationOrder())
	}
	currentB := activationFreshnessEvent("current-b", baseTime.Add(2*time.Minute))
	currentBResult, err := server.Ingest(ctx, currentB)
	if err != nil {
		t.Fatal(err)
	}
	if currentBResult.FlowID != initialResult.FlowID || currentBResult.AssetID != initialResult.AssetID {
		t.Fatalf("current B observation did not aggregate: %+v", currentBResult)
	}
	assertActivationDerivedState(t, ctx, server, initialResult.FlowID, initialResult.AssetID, currentB.EventID,
		"activation-B", "Cloud Service B", "OUI Vendor B", "host.api.edge.fresh.test", 2)

	if err := server.Pool().QueryRow(ctx, `SELECT state FROM behavioral_baselines WHERE asset_id=$1 AND dimension='registrable-domains'`, initialResult.AssetID).Scan(&baselineJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(baselineJSON, &baseline); err != nil {
		t.Fatal(err)
	}
	if baseline.Values["host.api.edge.fresh.test"] != 1 {
		t.Fatalf("current B managed PSL did not enter baseline: %v", baseline.Values)
	}

	// A deliberate later rollback to A is a new activation and therefore wins.
	if err := server.ConfigureLocalEnrichment(cfgA); err != nil {
		t.Fatal(err)
	}
	if server.LocalEnrichmentActivationOrder() != 3 {
		t.Fatalf("deliberate A rollback order=%d want=3", server.LocalEnrichmentActivationOrder())
	}
	resultA := runReenrichmentToComplete(t, server, ctx, "", MaxReenrichmentBatch)
	if resultA.ActiveGeneration != 3 {
		t.Fatalf("rollback re-enrichment active database generation=%d want=3", resultA.ActiveGeneration)
	}
	assertActivationDerivedState(t, ctx, server, initialResult.FlowID, initialResult.AssetID, currentB.EventID,
		"activation-A", "Cloud Service A", "OUI Vendor A", "api.edge.fresh.test", 3)
}

type storageIngestIdentity struct {
	flowID  string
	assetID string
}

func openFreshIntegrationStore(t *testing.T, ctx context.Context, existing *Store) *Store {
	t.Helper()
	store, err := Open(ctx, config.Database{URL: existing.Pool().Config().ConnString(), MaxConnections: 4})
	if err != nil {
		t.Fatal(err)
	}
	store.now = existing.now
	t.Cleanup(store.Close)
	return store
}

func writeActivationDatasetFixture(t *testing.T, directory, version string) config.Enrichment {
	t.Helper()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	cloudPath := filepath.Join(directory, "cloud.json")
	ouiPath := filepath.Join(directory, "oui.csv")
	suffixPath := filepath.Join(directory, "public_suffix_list.dat")
	cloud := fmt.Sprintf(`{"format":"overwatch-cloud-ranges-v1","version":"activation-%s","prefixes":[{"prefix":"203.0.113.0/24","provider":"aws","service":"Cloud Service %s","region":"region-%s"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`, version, version, version)
	if err := os.WriteFile(cloudPath, []byte(cloud), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ouiPath, []byte("Registry,Assignment,Organization Name\nMA-L,001122,OUI Vendor "+version+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	suffixes := "test\n*.fresh.test\n"
	if version == "B" {
		suffixes = "test\n*.edge.fresh.test\n"
	}
	if err := os.WriteFile(suffixPath, []byte(suffixes), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Enrichment{
		OUI:             config.DatasetFile{Path: ouiPath, Source: "activation OUI " + version},
		CloudRanges:     config.DatasetFile{Path: cloudPath, Source: "activation cloud " + version},
		PublicSuffix:    config.DatasetFile{Path: suffixPath, Source: "activation PSL " + version},
		MaxDatasetBytes: 1 << 20,
	}
}

func activationFreshnessEvent(id string, observedAt time.Time) contracts.Event {
	return contracts.Event{
		SchemaVersion:  contracts.SchemaVersion,
		EventID:        "activation-" + id,
		IdempotencyKey: "activation:" + id,
		SensorID:       "sensor-activation-freshness",
		Kind:           contracts.EventNetworkObservation,
		ObservedAt:     observedAt,
		Interface:      "en0",
		IPVersion:      4,
		Transport:      "tcp",
		Source:         contracts.Endpoint{MAC: "00:11:22:33:44:55", IP: "192.168.50.44", Port: 51044},
		Destination:    contracts.Endpoint{IP: "203.0.113.44", Port: 443},
		Packets:        1,
		Bytes:          128,
		Direction:      "outbound",
		Observation:    "activation-freshness-fixture",
		Evidence: []contracts.Evidence{{
			ID: "evidence-" + id, Source: "fixture", Summary: "cross-process activation ordering", Confidence: 1,
		}},
		Metadata: map[string]any{"tls_server_name": "host.api.edge.fresh.test"},
	}
}

func activationTunnelDomain() string {
	return "abcdefghijklmnopqrstuvwxyz0123456789abcdefghi.host.api.edge.fresh.test"
}

func waitForActivationLockWait(t *testing.T, ctx context.Context, store *Store) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type='Lock' AND query LIKE '%local_enrichment_activation_state%FOR SHARE%'`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("stale ingestion did not wait on the activation singleton lock")
}

func assertActivationDerivedState(t *testing.T, ctx context.Context, store *Store, flowID, assetID, domainEventID, version, service, vendor, registrable string, activation int64) {
	t.Helper()
	var gotVersion, gotService string
	var flowActivation int64
	if err := store.Pool().QueryRow(ctx, `SELECT dataset_version,cloud_service,local_enrichment_activation FROM flow_enrichments WHERE flow_id=$1`, flowID).Scan(&gotVersion, &gotService, &flowActivation); err != nil {
		t.Fatal(err)
	}
	if gotVersion != version || gotService != service || flowActivation != activation {
		t.Fatalf("flow enrichment version=%q service=%q activation=%d want=(%q,%q,%d)", gotVersion, gotService, flowActivation, version, service, activation)
	}
	var gotVendor, vendorSource string
	var vendorActivation int64
	if err := store.Pool().QueryRow(ctx, `SELECT vendor,vendor_source,local_oui_activation FROM assets WHERE id=$1`, assetID).Scan(&gotVendor, &vendorSource, &vendorActivation); err != nil {
		t.Fatal(err)
	}
	if gotVendor != vendor || vendorSource != "local-oui" || vendorActivation != activation {
		t.Fatalf("asset vendor=%q source=%q activation=%d want=(%q,local-oui,%d)", gotVendor, vendorSource, vendorActivation, vendor, activation)
	}
	var gotRegistrable string
	var domainActivation int64
	if err := store.Pool().QueryRow(ctx, `SELECT registrable_domain,managed_psl_activation FROM domain_attribution_evidence
		WHERE event_id=$1 AND attribution_source='tls-or-quic-server-name'`, domainEventID).Scan(&gotRegistrable, &domainActivation); err != nil {
		t.Fatal(err)
	}
	if gotRegistrable != registrable || domainActivation != activation {
		t.Fatalf("domain registrable=%q activation=%d want=(%q,%d)", gotRegistrable, domainActivation, registrable, activation)
	}
	var flowTerms, assetTerms string
	if err := store.Pool().QueryRow(ctx, `SELECT terms FROM search_entries WHERE resource_type='flow' AND resource_id=$1`, flowID).Scan(&flowTerms); err != nil {
		t.Fatal(err)
	}
	if err := store.Pool().QueryRow(ctx, `SELECT terms FROM search_entries WHERE resource_type='asset' AND resource_id=$1`, assetID).Scan(&assetTerms); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(flowTerms, service) || !strings.Contains(assetTerms, vendor) {
		t.Fatalf("canonical search terms omitted current enrichment: flow=%q asset=%q", flowTerms, assetTerms)
	}
}
