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

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMigrationAndIdempotentVerticalSlice(t *testing.T) {
	databaseURL := os.Getenv("OVERWATCH_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("OVERWATCH_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") }()
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	store, err := Open(ctx, config.Database{URL: parsed.String(), MaxConnections: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	observedAt := time.Date(2026, 8, 23, 16, 0, 0, 0, time.UTC)
	event := contracts.Event{
		SchemaVersion: 1, EventID: "evt-integration-1", IdempotencyKey: "fixture:1", SensorID: "sensor-test", Kind: contracts.EventServiceObservation,
		ObservedAt: observedAt, Interface: "en0", IPVersion: 4, Transport: "tcp",
		Source:      contracts.Endpoint{MAC: "02:00:00:00:00:10", IP: "192.168.1.10", Hostname: "overwatch-laptop.local"},
		Destination: contracts.Endpoint{IP: "192.168.1.1", Hostname: "control.example.test", Port: 443}, Packets: 2, Bytes: 240, Direction: "local", Observation: "fixture",
		Service:  &contracts.Service{Port: 22, Protocol: "tcp", Name: "ssh", Product: "OpenSSH", Version: "9.9", Confidence: 95},
		Evidence: []contracts.Evidence{{ID: "evidence-integration-1", Source: "fixture", Summary: "Deterministic service fixture", Confidence: 1}},
	}
	first, err := store.Ingest(ctx, event)
	if err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	if first.AssetID == "" || first.FlowID == "" || first.AlertID == "" {
		t.Fatalf("incomplete ingest result: %+v", first)
	}
	duplicate, err := store.Ingest(ctx, event)
	if err != nil || !duplicate.Duplicate {
		t.Fatalf("duplicate ingest: result=%+v err=%v", duplicate, err)
	}
	asset, err := store.GetAsset(ctx, first.AssetID)
	if err != nil {
		t.Fatalf("get asset: %v", err)
	}
	if len(asset.Services) != 1 || len(asset.IdentityEvidence) != 1 || !strings.Contains(asset.ConfidenceReason, "link-layer") {
		t.Fatalf("unexpected asset: %+v", asset)
	}
	listedAssets, err := store.ListAssets(ctx, structToListOptions(10))
	if err != nil || len(listedAssets.Items) != 1 || len(listedAssets.Items[0].Services) != 1 {
		t.Fatalf("asset list omitted service enrichment: %+v err=%v", listedAssets, err)
	}
	for _, query := range []string{"OpenSSH", "02:00:00:00:00:10", "overwatch-laptop.local", "laptop"} {
		matching, queryErr := store.ListAssets(ctx, storage.ListOptions{Limit: 10, Query: query})
		if queryErr != nil || len(matching.Items) != 1 || matching.Items[0].ID != first.AssetID {
			t.Fatalf("asset search %q result=%+v err=%v", query, matching, queryErr)
		}
	}
	flows, err := store.ListFlows(ctx, structToListOptions(10))
	if err != nil || len(flows.Items) != 1 || flows.Items[0].PacketsForward+flows.Items[0].PacketsReverse != 2 {
		t.Fatalf("unexpected flows: %+v err=%v", flows, err)
	}
	if flows.Items[0].InitiatorIP != event.Source.IP || flows.Items[0].ResponderIP != event.Destination.IP || flows.Items[0].Initiator.Name != event.Source.Hostname || flows.Items[0].Initiator.DeviceType != "laptop" || len(flows.Items[0].Responder.Domains) != 1 || flows.Items[0].Responder.Domains[0] != event.Destination.Hostname {
		t.Fatalf("flow direction or endpoint identity was lost: %+v", flows.Items[0])
	}
	alerts, err := store.ListAlerts(ctx, structToListOptions(10))
	if err != nil || len(alerts.Items) != 2 {
		t.Fatalf("unexpected alerts: %+v err=%v", alerts, err)
	}
	identifierHash := "sha256:" + strings.Repeat("a", 64)
	adFirst := event
	adFirst.EventID = "evt-ad-first"
	adFirst.IdempotencyKey = "fixture:ad:first"
	adFirst.Kind = contracts.EventNetworkObservation
	adFirst.Service = nil
	adFirst.ObservedAt = observedAt.Add(500 * time.Millisecond)
	adFirst.Metadata = map[string]any{"advertising_id_hashes": []map[string]any{{"kind": "idfa", "hash": identifierHash, "domain": "app.appsflyer.com"}}}
	if _, err := store.Ingest(ctx, adFirst); err != nil {
		t.Fatalf("first advertising identifier sighting: %v", err)
	}

	var wait sync.WaitGroup
	errorsChannel := make(chan error, 8)
	for index := 0; index < 8; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			concurrent := event
			concurrent.EventID = fmt.Sprintf("evt-concurrent-%d", index)
			concurrent.IdempotencyKey = fmt.Sprintf("fixture:concurrent:%d", index)
			concurrent.ObservedAt = observedAt.Add(time.Duration(index+1) * time.Second)
			concurrent.Kind = contracts.EventNetworkObservation
			concurrent.Service = nil
			_, ingestErr := store.Ingest(ctx, concurrent)
			errorsChannel <- ingestErr
		}(index)
	}
	wait.Wait()
	close(errorsChannel)
	for ingestErr := range errorsChannel {
		if ingestErr != nil {
			t.Fatalf("concurrent asset update: %v", ingestErr)
		}
	}
	var assetCount int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM assets`).Scan(&assetCount); err != nil || assetCount != 1 {
		t.Fatalf("concurrent strong identity created %d assets: %v", assetCount, err)
	}
	secondEvent := event
	secondEvent.EventID = "evt-second-asset"
	secondEvent.IdempotencyKey = "fixture:second-asset"
	secondEvent.Source = contracts.Endpoint{MAC: "02:00:00:00:00:20", IP: "192.168.1.20", Hostname: "second.local"}
	secondEvent.ObservedAt = observedAt.Add(20 * time.Second)
	secondEvent.Kind = contracts.EventNetworkObservation
	secondEvent.Service = nil
	secondEvent.Metadata = map[string]any{"advertising_id_hashes": []map[string]any{{"kind": "idfa", "hash": identifierHash, "domain": "app.appsflyer.com"}}}
	secondResult, err := store.Ingest(ctx, secondEvent)
	if err != nil {
		t.Fatal(err)
	}
	var identifierSightings int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM advertising_identifier_sightings WHERE identifier_hash=$1`, identifierHash).Scan(&identifierSightings); err != nil || identifierSightings != 2 {
		t.Fatalf("advertising identifier sightings=%d err=%v", identifierSightings, err)
	}
	alerts, err = store.ListAlerts(ctx, structToListOptions(20))
	foundMovement := false
	for _, alert := range alerts.Items {
		foundMovement = foundMovement || alert.RuleID == "privacy.ad_identifier_movement"
	}
	if err != nil || !foundMovement {
		t.Fatalf("advertising identifier movement alert missing: %+v err=%v", alerts, err)
	}
	action, err := store.MergeAssets(ctx, secondResult.AssetID, first.AssetID, "integration-test", "fixture identities belong together")
	if err != nil || action.TargetAssetID != first.AssetID {
		t.Fatalf("merge action=%+v err=%v", action, err)
	}
	if _, err := store.MergeAssets(ctx, secondResult.AssetID, first.AssetID, "integration-test", "duplicate merge fixture"); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("merged-root conflict error=%v", err)
	}
	if _, err := store.MergeAssets(ctx, first.AssetID, first.AssetID, "integration-test", "same identity fixture"); !errors.Is(err, storage.ErrInvalidInput) {
		t.Fatalf("same-identity validation error=%v", err)
	}
	merged, err := store.GetAsset(ctx, first.AssetID)
	if err != nil || len(merged.MACs) != 2 {
		t.Fatalf("merged evidence=%+v err=%v", merged, err)
	}
	if _, err := store.SplitAsset(ctx, secondResult.AssetID, "integration-test", "restore fixture identity"); err != nil {
		t.Fatalf("split: %v", err)
	}
	if _, err := store.SplitAsset(ctx, secondResult.AssetID, "integration-test", "duplicate split fixture"); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("unmerged split conflict error=%v", err)
	}

	retentionNow := observedAt.AddDate(0, 0, 40)
	preview, err := store.RunRetention(ctx, config.Retention{ObservationsDays: 30, FlowsDays: 14, AuditDays: 365}, retentionNow, true)
	if err != nil || preview.DeletedCounts["observations"] != 11 || preview.DeletedCounts["flows"] != 2 || preview.DeletedCounts["advertising_identifier_sightings"] != 2 {
		t.Fatalf("retention preview=%+v err=%v", preview, err)
	}
	retained, err := store.RunRetention(ctx, config.Retention{ObservationsDays: 30, FlowsDays: 14, AuditDays: 365}, retentionNow, false)
	if err != nil || retained.JobID == "" || retained.DeletedCounts["observations"] != 11 || retained.DeletedCounts["advertising_identifier_sightings"] != 2 {
		t.Fatalf("retention result=%+v err=%v", retained, err)
	}
}

func structToListOptions(limit int) storage.ListOptions { return storage.ListOptions{Limit: limit} }
