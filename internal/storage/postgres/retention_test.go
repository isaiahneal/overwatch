package postgres

import (
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
)

func TestV12RunRetentionDeletesFlowSearchEntries(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-retention','Retention sensor')`); err != nil {
		t.Fatalf("seed retention sensor: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO domain_resolutions(id,sensor_id,address,domain,source,confidence,first_seen,last_seen)
		VALUES
			('resolution-expired','sensor-retention','198.51.100.10','expired.example.test','dns',0.9,$1,$1),
			('resolution-recent','sensor-retention','198.51.100.11','recent.example.test','dns',0.9,$2,$2)`,
		now.AddDate(0, 0, -40), now.AddDate(0, 0, -2)); err != nil {
		t.Fatalf("seed domain resolutions: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port)
		VALUES
			('flow-expired','retention-expired','sensor-retention',4,'tcp','192.0.2.10',41000,'198.51.100.10',443,'outbound',$1,$2,'192.0.2.10',41000,'198.51.100.10',443),
			('flow-recent','retention-recent','sensor-retention',4,'tcp','192.0.2.10',41001,'198.51.100.11',443,'outbound',$3,$3,'192.0.2.10',41001,'198.51.100.11',443)`,
		now.AddDate(0, 0, -30), now.AddDate(0, 0, -20), now.AddDate(0, 0, -2)); err != nil {
		t.Fatalf("seed retention flows: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO search_entries(resource_type,resource_id,title,route,terms,occurred_at)
		VALUES
			('flow','flow-expired','Expired flow','#flows?flow=flow-expired','flow expired',$1),
			('flow','flow-recent','Recent flow','#flows?flow=flow-recent','flow recent',$2),
			('asset','asset-unrelated','Unrelated asset','#assets?inspect=asset-unrelated','asset unrelated',$2)`,
		now.AddDate(0, 0, -20), now.AddDate(0, 0, -2)); err != nil {
		t.Fatalf("seed retention search entries: %v", err)
	}

	policy := config.Retention{ObservationsDays: 30, FlowsDays: 14, AuditDays: 365}
	preview, err := store.RunRetention(ctx, policy, now, true)
	if err != nil || preview.DeletedCounts["flows"] != 1 {
		t.Fatalf("retention preview=%+v err=%v", preview, err)
	}
	if preview.DeletedCounts["domain_resolutions"] != 1 {
		t.Fatalf("domain-resolution retention preview=%+v", preview)
	}
	assertRetentionRowCount(t, store, "SELECT count(*) FROM search_entries", 3)

	result, err := store.RunRetention(ctx, policy, now, false)
	if err != nil || result.DeletedCounts["flows"] != 1 {
		t.Fatalf("retention result=%+v err=%v", result, err)
	}
	if result.DeletedCounts["domain_resolutions"] != 1 {
		t.Fatalf("domain-resolution retention result=%+v", result)
	}
	assertRetentionRowCount(t, store, "SELECT count(*) FROM domain_resolutions WHERE id='resolution-expired'", 0)
	assertRetentionRowCount(t, store, "SELECT count(*) FROM domain_resolutions WHERE id='resolution-recent'", 1)
	assertRetentionRowCount(t, store, "SELECT count(*) FROM flows WHERE id='flow-expired'", 0)
	assertRetentionRowCount(t, store, "SELECT count(*) FROM search_entries WHERE resource_type='flow' AND resource_id='flow-expired'", 0)
	assertRetentionRowCount(t, store, "SELECT count(*) FROM search_entries WHERE resource_type='flow' AND resource_id='flow-recent'", 1)
	assertRetentionRowCount(t, store, "SELECT count(*) FROM search_entries WHERE resource_type='asset' AND resource_id='asset-unrelated'", 1)
}

func TestV12RunRetentionRollsBackFlowSearchCleanupWhenFlowDeleteFails(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-retention-rollback','Retention rollback sensor')`); err != nil {
		t.Fatalf("seed rollback sensor: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO flows(id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port)
		VALUES('flow-retention-rollback','retention-rollback','sensor-retention-rollback',4,'tcp','192.0.2.20',42000,'198.51.100.20',443,'outbound',$1,$1,'192.0.2.20',42000,'198.51.100.20',443)`, now.AddDate(0, 0, -20)); err != nil {
		t.Fatalf("seed rollback flow: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		INSERT INTO search_entries(resource_type,resource_id,title,route,terms,occurred_at)
		VALUES('flow','flow-retention-rollback','Rollback flow','#flows?flow=flow-retention-rollback','flow rollback',$1)`, now.AddDate(0, 0, -20)); err != nil {
		t.Fatalf("seed rollback search entry: %v", err)
	}
	if _, err := store.Pool().Exec(ctx, `
		CREATE FUNCTION reject_retention_flow_delete() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'forced retention delete failure';
		END
		$$;
		CREATE TRIGGER reject_retention_flow_delete BEFORE DELETE ON flows
		FOR EACH ROW EXECUTE FUNCTION reject_retention_flow_delete()`); err != nil {
		t.Fatalf("install rollback trigger: %v", err)
	}

	_, err := store.RunRetention(ctx, config.Retention{ObservationsDays: 30, FlowsDays: 14, AuditDays: 365}, now, false)
	if err == nil {
		t.Fatal("retention unexpectedly succeeded")
	}
	assertRetentionRowCount(t, store, "SELECT count(*) FROM flows WHERE id='flow-retention-rollback'", 1)
	assertRetentionRowCount(t, store, "SELECT count(*) FROM search_entries WHERE resource_type='flow' AND resource_id='flow-retention-rollback'", 1)
}

func assertRetentionRowCount(t *testing.T, store *Store, query string, want int) {
	t.Helper()
	var got int
	if err := store.Pool().QueryRow(t.Context(), query).Scan(&got); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if got != want {
		t.Fatalf("row count=%d want=%d for %q", got, want, query)
	}
}
