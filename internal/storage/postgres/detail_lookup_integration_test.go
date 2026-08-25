package postgres

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/storage"
)

func TestV13ExactDetailLookupsReachPastBoundedLists(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	older := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name) VALUES('sensor-detail','Detail fixture')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flows(
		id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,
		direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port
	) VALUES
		('flow-detail-old','detail-old','sensor-detail',4,'tcp','192.168.50.10',41000,'198.51.100.10',443,'outbound',$1,$1,'192.168.50.10',41000,'198.51.100.10',443),
		('flow-detail-new','detail-new','sensor-detail',4,'udp','192.168.50.10',51000,'198.51.100.11',53,'outbound',$2,$2,'192.168.50.10',51000,'198.51.100.11',53)`, older, newer); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO detections(
		id,rule_id,title,severity,confidence,why,recommendation,evidence,dedup_key,first_occurrence,last_occurrence
	) VALUES
		('detection-detail-old','detail.old','Old retained signal','low',0.6,'old why','old next','[]','detail-old',$1,$1),
		('detection-detail-new','detail.new','New signal','medium',0.7,'new why','new next','[]','detail-new',$2,$2)`, older, newer); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO alerts(id,detection_id) VALUES
		('alert-detail-old','detection-detail-old'),('alert-detail-new','detection-detail-new')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO scan_runs(
		id,sensor_id,initiator,profile,authorized_scope,status,started_at
	) VALUES
		('scan-detail-old','sensor-detail','fixture','routine','192.168.50.0/24','completed',$1),
		('scan-detail-new','sensor-detail','fixture','fast','192.168.50.0/24','completed',$2)`, older, newer); err != nil {
		t.Fatal(err)
	}

	flowPage, err := store.ListFlows(ctx, storage.ListOptions{Limit: 1})
	if err != nil || len(flowPage.Items) != 1 || flowPage.Items[0].ID != "flow-detail-new" {
		t.Fatalf("bounded flow page=%+v err=%v", flowPage, err)
	}
	flow, err := store.GetFlow(ctx, "flow-detail-old")
	if err != nil || flow.ID != "flow-detail-old" || flow.Responder.IP != "198.51.100.10" {
		t.Fatalf("exact retained flow=%+v err=%v", flow, err)
	}

	alertPage, err := store.ListAlerts(ctx, storage.ListOptions{Limit: 1})
	if err != nil || len(alertPage.Items) != 1 || alertPage.Items[0].ID != "alert-detail-new" {
		t.Fatalf("bounded alert page=%+v err=%v", alertPage, err)
	}
	alert, err := store.GetAlert(ctx, "alert-detail-old")
	if err != nil || alert.ID != "alert-detail-old" || alert.Title != "Old retained signal" {
		t.Fatalf("exact retained alert=%+v err=%v", alert, err)
	}

	scanPage, err := store.ListScans(ctx, storage.ListOptions{Limit: 1})
	if err != nil || len(scanPage.Items) != 1 || scanPage.Items[0].ID != "scan-detail-new" {
		t.Fatalf("bounded scan page=%+v err=%v", scanPage, err)
	}
	scan, err := store.GetScan(ctx, "scan-detail-old")
	if err != nil || scan.ID != "scan-detail-old" || scan.Profile != "routine" {
		t.Fatalf("exact retained scan=%+v err=%v", scan, err)
	}
}

func TestV13ExactDetailLookupsReturnNotFound(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	for name, lookup := range map[string]func() error{
		"flow":  func() error { _, err := store.GetFlow(ctx, "missing-flow"); return err },
		"alert": func() error { _, err := store.GetAlert(ctx, "missing-alert"); return err },
		"scan":  func() error { _, err := store.GetScan(ctx, "missing-scan"); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := lookup(); err != storage.ErrNotFound {
				t.Fatalf("error=%v, want storage.ErrNotFound", err)
			}
		})
	}
}

func TestV13FlowAttributionHydrationUsesBoundedHeadsWithLargeSameFlowHistory(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	observedAt := time.Date(2026, 8, 25, 15, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name)
		VALUES('sensor-attribution-history','Attribution history fixture')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flows(
		id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,
		direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port)
		VALUES('flow-attribution-history','flow-attribution-history','sensor-attribution-history',4,'tcp',
			'192.168.50.80',53000,'203.0.113.80',443,'outbound',$1,$1,
			'192.168.50.80',53000,'203.0.113.80',443)`, observedAt); err != nil {
		t.Fatal(err)
	}
	const duplicateRows = 50_000
	if _, err := store.Pool().Exec(ctx, `INSERT INTO domain_attribution_evidence(
		id,flow_id,sensor_id,observed_domain,normalized_domain,resolved_ip,flow_time,
		attribution_source,confidence,basis)
		SELECT 'attribution-history-duplicate-'||lpad(item::text,6,'0'),'flow-attribution-history',
			'sensor-attribution-history','duplicate.example.test','duplicate.example.test','203.0.113.80',
			$1::timestamptz+($2-item)*interval '1 microsecond','client-scoped-dns',0.70,'large duplicate history fixture'
		FROM generate_series(1,$2) AS item`, observedAt, duplicateRows); err != nil {
		t.Fatal(err)
	}
	const distinctRows = 10_000
	if _, err := store.Pool().Exec(ctx, `INSERT INTO domain_attribution_evidence(
		id,flow_id,sensor_id,observed_domain,normalized_domain,resolved_ip,flow_time,
		attribution_source,confidence,basis,selected)
		SELECT 'attribution-history-bulk-'||lpad(item::text,6,'0'),'flow-attribution-history',
			'sensor-attribution-history','bulk-'||lpad(item::text,6,'0')||'.example.test',
			'bulk-'||lpad(item::text,6,'0')||'.example.test','203.0.113.80',
			$1::timestamptz-item*interval '1 second','adapter-server-name',0.60,
			'large distinct-domain history fixture',true
		FROM generate_series(1,$2) AS item`, observedAt, distinctRows); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 12; index++ {
		domain := fmt.Sprintf("candidate-%02d.example.test", index)
		source := "client-scoped-dns"
		selected := index == 10
		confidence := 0.80 + float64(index)/100
		if index == 11 {
			source = "tls-or-quic-server-name"
			selected = true
		}
		if _, err := store.Pool().Exec(ctx, `INSERT INTO domain_attribution_evidence(
			id,flow_id,sensor_id,observed_domain,normalized_domain,resolved_ip,flow_time,
			attribution_source,confidence,basis,selected)
			VALUES($1,'flow-attribution-history','sensor-attribution-history',$2,$2,'203.0.113.80',
				$3,$4,$5,'distinct-domain history fixture',$6)`,
			fmt.Sprintf("attribution-history-candidate-%02d", index), domain,
			observedAt.Add(time.Duration(index)*time.Second), source, confidence, selected); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Pool().Exec(ctx, `ANALYZE domain_attribution_evidence,flow_domain_attribution_heads`); err != nil {
		t.Fatal(err)
	}

	flowIDs := []string{"flow-attribution-history"}
	summaryPlan := explainPlan(t, ctx, store, flowAttributionSummaryQuery, flowIDs)
	rowsPlan := explainPlan(t, ctx, store, flowAttributionRowsQuery, flowIDs)
	t.Logf("bounded attribution summary plan:\n%s\nbounded attribution rows plan:\n%s", summaryPlan, rowsPlan)
	for _, index := range []string{
		"flow_domain_attribution_heads_pkey",
		"flow_domain_attribution_heads_priority_idx",
		"domain_attribution_flow_selected_direct_idx",
		"domain_attribution_flow_selected_dns_idx",
	} {
		if !strings.Contains(summaryPlan+rowsPlan, index) {
			t.Fatalf("flow attribution hydration did not use %s:\n%s\n%s", index, summaryPlan, rowsPlan)
		}
	}
	for _, unbounded := range []string{
		"Seq Scan on domain_attribution_evidence",
		"Seq Scan on flow_domain_attribution_heads",
		"domain_attribution_flow_domain_best_idx",
	} {
		if strings.Contains(summaryPlan, unbounded) || strings.Contains(rowsPlan, unbounded) {
			t.Fatalf("flow attribution hydration regressed to full-history work %q:\n%s\n%s", unbounded, summaryPlan, rowsPlan)
		}
	}

	flow, err := store.GetFlow(ctx, "flow-attribution-history")
	if err != nil {
		t.Fatal(err)
	}
	if flow.AttributionStatus != "exact" || flow.AttributionCandidates != 8 || len(flow.Attributions) != 8 || !strings.Contains(flow.AttributionReason, "directly") {
		t.Fatalf("bounded attribution state=%+v", flow)
	}
	seenDomains := make(map[string]bool, len(flow.Attributions))
	for _, attribution := range flow.Attributions {
		if seenDomains[attribution.NormalizedDomain] {
			t.Fatalf("duplicate display domain %q in %+v", attribution.NormalizedDomain, flow.Attributions)
		}
		seenDomains[attribution.NormalizedDomain] = true
	}
	for _, selectedDomain := range []string{"candidate-10.example.test", "candidate-11.example.test"} {
		if !seenDomains[selectedDomain] {
			t.Fatalf("display omitted selected domain %q: %+v", selectedDomain, flow.Attributions)
		}
	}

	if _, err := store.Pool().Exec(ctx, `DELETE FROM domain_attribution_evidence
		WHERE id='attribution-history-duplicate-000001'`); err != nil {
		t.Fatal(err)
	}
	var replacement string
	if err := store.Pool().QueryRow(ctx, `SELECT evidence_id FROM flow_domain_attribution_heads
		WHERE flow_id='flow-attribution-history' AND normalized_domain='duplicate.example.test'`).Scan(&replacement); err != nil {
		t.Fatal(err)
	}
	if replacement != "attribution-history-duplicate-000002" {
		t.Fatalf("deleted attribution head replacement=%q want next strongest duplicate", replacement)
	}
}
