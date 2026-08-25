package postgres

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestV13FlowSearchRebuildBoundsHotTupleAndDuplicateDomainHistory(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name)
		VALUES('sensor-search-hot-history','Search hot-history fixture')`); err != nil {
		t.Fatal(err)
	}
	startedAt := time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO flows(
		id,flow_key,sensor_id,address_family,protocol,source_ip,source_port,destination_ip,destination_port,
		direction,first_seen,last_seen,initiator_ip,initiator_port,responder_ip,responder_port,initiator_inferred)
		VALUES('flow-search-hot-history','flow-search-hot-history','sensor-search-hot-history',4,'tcp',
			'192.168.50.44',54400,'203.0.113.44',443,'outbound',$1,$2,
			'192.168.50.44',54400,'203.0.113.44',443,false)`, startedAt, startedAt.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}

	const duplicateDomains = 10_001
	if _, err := store.Pool().Exec(ctx, `INSERT INTO domain_attribution_evidence(
		id,flow_id,sensor_id,observed_domain,normalized_domain,resolved_ip,flow_time,
		attribution_source,confidence,basis,selected)
		SELECT 'search-hot-duplicate-'||lpad(item::text,6,'0'),'flow-search-hot-history',
			'sensor-search-hot-history','duplicate.search.example','duplicate.search.example','203.0.113.44',
			$1::timestamptz+item*interval '1 microsecond','adapter-server-name',0.99,
			'duplicate selected history fixture',true
		FROM generate_series(1,$2) AS item`, startedAt, duplicateDomains); err != nil {
		t.Fatal(err)
	}
	const unrelatedDomainHeads = 5_000
	if _, err := store.Pool().Exec(ctx, `INSERT INTO domain_attribution_evidence(
		id,flow_id,sensor_id,observed_domain,normalized_domain,resolved_ip,flow_time,
		attribution_source,confidence,basis,selected)
		SELECT 'search-hot-low-domain-'||lpad(item::text,6,'0'),'flow-search-hot-history',
			'sensor-search-hot-history','low-'||lpad(item::text,6,'0')||'.search.example',
			'low-'||lpad(item::text,6,'0')||'.search.example','203.0.113.44',
			$1::timestamptz-item*interval '1 second','adapter-server-name',0.10,
			'low-priority domain-head fixture',true
		FROM generate_series(1,$2) AS item`, startedAt, unrelatedDomainHeads); err != nil {
		t.Fatal(err)
	}
	for index := 1; index <= 10; index++ {
		domain := fmt.Sprintf("candidate-%02d.search.example", index)
		if _, err := store.Pool().Exec(ctx, `INSERT INTO domain_attribution_evidence(
			id,flow_id,sensor_id,observed_domain,normalized_domain,resolved_ip,flow_time,
			attribution_source,confidence,basis,selected)
			VALUES($1,'flow-search-hot-history','sensor-search-hot-history',$2,$2,'203.0.113.44',
				$3,'adapter-server-name',$4,'high-priority domain fixture',true)`,
			fmt.Sprintf("search-hot-candidate-%02d", index), domain,
			startedAt.Add(time.Duration(index)*time.Second), 0.90+float64(index)/1000); err != nil {
			t.Fatal(err)
		}
	}

	const observationsPerDirection = 50_000
	if _, err := store.Pool().Exec(ctx, `INSERT INTO observations(
		event_id,idempotency_key,schema_version,sensor_id,kind,observed_at,transport,
		source_ip,destination_ip,observation_source,evidence,metadata)
		SELECT 'search-hot-forward-'||lpad(item::text,6,'0'),
			'search-hot-forward-idem-'||lpad(item::text,6,'0'),1,'sensor-search-hot-history',
			'network.observation',$1::timestamptz+item*interval '1 microsecond','tcp',
			'192.168.50.44','203.0.113.44','search-hot-fixture','[]'::jsonb,
			jsonb_build_object('process_path','forward-hot-'||lpad(item::text,6,'0'))
		FROM generate_series(1,$2) AS item`, startedAt, observationsPerDirection); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO observations(
		event_id,idempotency_key,schema_version,sensor_id,kind,observed_at,transport,
		source_ip,destination_ip,observation_source,evidence,metadata)
		SELECT 'search-hot-reverse-'||lpad(item::text,6,'0'),
			'search-hot-reverse-idem-'||lpad(item::text,6,'0'),1,'sensor-search-hot-history',
			'network.observation',$1::timestamptz+item*interval '1 microsecond','tcp',
			'203.0.113.44','192.168.50.44','search-hot-fixture','[]'::jsonb,
			jsonb_build_object('process_path','reverse-hot-'||lpad(item::text,6,'0'))
		FROM generate_series(1,$2) AS item`, startedAt, observationsPerDirection); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO observations(
		event_id,idempotency_key,schema_version,sensor_id,kind,observed_at,transport,
		source_ip,destination_ip,observation_source,evidence,metadata) VALUES
		('search-hot-forward-marker','search-hot-forward-marker-idem',1,'sensor-search-hot-history',
			'network.observation',$1,'tcp','192.168.50.44','203.0.113.44','search-hot-fixture','[]',
			'{"process_path":"forward-retained-marker"}'),
		('search-hot-reverse-marker','search-hot-reverse-marker-idem',1,'sensor-search-hot-history',
			'network.observation',$2,'tcp','203.0.113.44','192.168.50.44','search-hot-fixture','[]',
			'{"process_path":"reverse-retained-marker"}')`, startedAt.Add(time.Hour), startedAt.Add(time.Hour+time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `ANALYZE observations,domain_attribution_evidence,flow_domain_attribution_heads`); err != nil {
		t.Fatal(err)
	}

	plan := explainPlan(t, ctx, store, rebuildFlowSearchEntrySQL, "flow-search-hot-history")
	t.Logf("hot-tuple and duplicate-domain search rebuild plan:\n%s", plan)
	for _, index := range []string{
		"observations_search_tuple_time_idx",
		"flow_domain_attribution_heads_priority_idx",
		"domain_attribution_evidence_pkey",
	} {
		if !strings.Contains(plan, index) {
			t.Fatalf("flow search rebuild did not use %s:\n%s", index, plan)
		}
	}
	for _, broadPath := range []string{
		"Seq Scan on observations",
		"Seq Scan on domain_attribution_evidence",
		"Seq Scan on flow_domain_attribution_heads",
		"Bitmap Heap Scan on observations",
		"BitmapOr",
		"domain_attribution_flow_selected_idx",
		"domain_attribution_flow_domain_best_idx",
	} {
		if strings.Contains(plan, broadPath) {
			t.Fatalf("flow search rebuild used broad history path %q:\n%s", broadPath, plan)
		}
	}

	var terms string
	if err := store.Pool().QueryRow(ctx, `SELECT terms FROM search_entries
		WHERE resource_type='flow' AND resource_id='flow-search-hot-history'`).Scan(&terms); err != nil {
		t.Fatal(err)
	}
	for _, retained := range []string{
		"duplicate.search.example",
		"candidate-10.search.example",
		"forward-retained-marker",
		"reverse-retained-marker",
	} {
		if !strings.Contains(terms, retained) {
			t.Fatalf("bounded search terms omitted %q: %q", retained, terms)
		}
	}
	if count := strings.Count(terms, "duplicate.search.example"); count != 1 {
		t.Fatalf("duplicate selected domain occurred %d times in search terms: %q", count, terms)
	}
	if strings.Contains(terms, "candidate-01.search.example") || strings.Contains(terms, "low-000001.search.example") {
		t.Fatalf("bounded search terms retained a low-priority domain: %q", terms)
	}
}
