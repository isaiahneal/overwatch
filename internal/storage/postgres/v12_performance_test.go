package postgres

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var performanceSchemaSequence atomic.Uint64

const dnsAttributionBenchmarkQuery = `SELECT normalized_domain,resolution_time,ttl_seconds,expires_at,confidence
	FROM domain_attribution_evidence
	WHERE sensor_id=$1 AND client_ip=$2 AND resolved_ip=$3
	AND ($4='' OR asset_id=$4) AND resolution_time IS NOT NULL AND expires_at >= $5 AND resolution_time <= $5
	ORDER BY confidence DESC,resolution_time DESC LIMIT 8`

const globalSearchPlanQuery = `WITH parsed_query AS (
	SELECT (string_agg(quote_literal(lexeme) || ':*', ' & ' ORDER BY lexeme))::tsquery AS value
	FROM unnest(tsvector_to_array(to_tsvector('simple', $1::text))) AS parsed(lexeme)
)
SELECT resource_type,resource_id,title,subtitle,route,occurred_at
FROM search_entries CROSS JOIN parsed_query
WHERE parsed_query.value IS NOT NULL AND search_vector @@ parsed_query.value
ORDER BY ts_rank(search_vector, parsed_query.value) DESC,
	occurred_at DESC NULLS LAST,resource_type,resource_id
LIMIT $2::integer`

const assetTimelinePlanQuery = `WITH timeline AS (
	SELECT o.event_id AS id,'observation'::text AS type,o.kind AS title,
		o.observation_source||CASE WHEN o.destination_ip IS NOT NULL THEN ' · '||host(o.destination_ip) ELSE '' END AS summary,
		o.observed_at AS occurred_at,NULL::double precision AS confidence,o.observation_source AS source,o.event_id AS resource_id,o.metadata
	FROM observations o WHERE o.asset_id=$1
	UNION ALL
	SELECT d.id,'detection',d.title,d.why,d.last_occurrence,d.confidence,'overwatch-rule',d.id,d.metadata
	FROM detections d WHERE d.asset_id=$1
	UNION ALL
	SELECT r.id,'role-change','Asset role changed',r.previous_role||' → '||r.new_role,r.occurred_at,NULL::double precision,r.actor,r.id,jsonb_build_object('previous_role',r.previous_role,'new_role',r.new_role,'reason',r.reason)
	FROM asset_role_changes r WHERE r.asset_id=$1
	UNION ALL
	SELECT f.id,'scan-change','Discovery change',f.summary,f.observed_at,NULL::double precision,'active-discovery',f.id,jsonb_build_object('difference_type',f.difference_type,'scan_id',f.scan_id)
	FROM scan_differences f WHERE f.asset_id=$1
	UNION ALL
	SELECT e.id,'investigation',i.title,e.summary,e.observed_at,e.confidence,e.source,i.id,e.metadata
	FROM investigation_evidence e JOIN investigations i ON i.id=e.investigation_id WHERE i.primary_asset_id=$1
) SELECT id,type,title,summary,occurred_at,confidence,source,resource_id,metadata FROM timeline
WHERE ($2::timestamptz IS NULL OR (occurred_at,id)<($2,$3))
AND ($4::timestamptz IS NULL OR occurred_at >= $4) AND ($5::timestamptz IS NULL OR occurred_at <= $5)
AND (cardinality($6::text[])=0 OR type=ANY($6::text[]))
ORDER BY occurred_at DESC,id DESC LIMIT $7`

func BenchmarkV12DNSAttributionLookup(b *testing.B) {
	for _, recordCount := range []int{1_000, 10_000} {
		b.Run(fmt.Sprintf("records_%d", recordCount), func(b *testing.B) {
			store, ctx := newV12PerformanceStore(b)
			seedV12PerformanceIdentity(b, ctx, store)
			seedDNSAttributionEvidence(b, ctx, store, recordCount)
			if _, err := store.pool.Exec(ctx, "ANALYZE domain_attribution_evidence"); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				rows, err := store.pool.Query(ctx, dnsAttributionBenchmarkQuery, "sensor-performance", "192.168.50.10", "203.0.113.7", "asset-performance", performanceBaseTime)
				if err != nil {
					b.Fatal(err)
				}
				count := 0
				for rows.Next() {
					var domain string
					var resolutionTime, expiresAt time.Time
					var ttl int
					var confidence float64
					if err := rows.Scan(&domain, &resolutionTime, &ttl, &expiresAt, &confidence); err != nil {
						rows.Close()
						b.Fatal(err)
					}
					count++
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					b.Fatal(err)
				}
				rows.Close()
				if count == 0 || count > 8 {
					b.Fatalf("DNS attribution rows=%d want 1..8", count)
				}
			}
			b.ReportMetric(float64(recordCount), "history_rows")
		})
	}
}

func BenchmarkV12InvestigationEvidence(b *testing.B) {
	for _, rowCount := range []int{1_000, 10_000} {
		b.Run(fmt.Sprintf("rows_%d", rowCount), func(b *testing.B) {
			store, ctx := newV12PerformanceStore(b)
			seedV12PerformanceIdentity(b, ctx, store)
			seedInvestigationEvidence(b, ctx, store, rowCount)
			if _, err := store.pool.Exec(ctx, "ANALYZE investigations, investigation_evidence"); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				page, err := store.InvestigationEvidence(ctx, "investigation-performance", storage.ListOptions{Limit: 100})
				if err != nil {
					b.Fatal(err)
				}
				if len(page.Items) != 100 || page.NextCursor == "" {
					b.Fatalf("evidence rows=%d cursor=%q want bounded page", len(page.Items), page.NextCursor)
				}
			}
			b.ReportMetric(float64(rowCount), "history_rows")
		})
	}
}

func BenchmarkV12AssetTimelinePage(b *testing.B) {
	for _, rowCount := range []int{1_000, 10_000} {
		b.Run(fmt.Sprintf("rows_%d", rowCount), func(b *testing.B) {
			store, ctx := newV12PerformanceStore(b)
			seedV12PerformanceIdentity(b, ctx, store)
			seedAssetRoleTimeline(b, ctx, store, rowCount)
			if _, err := store.pool.Exec(ctx, "ANALYZE asset_role_changes"); err != nil {
				b.Fatal(err)
			}
			first, err := store.AssetTimeline(ctx, "asset-performance", storage.TimelineOptions{Limit: 100})
			if err != nil || len(first.Items) != 100 || first.NextCursor == "" {
				b.Fatalf("first timeline page rows=%d cursor=%q err=%v", len(first.Items), first.NextCursor, err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				page, queryErr := store.AssetTimeline(ctx, "asset-performance", storage.TimelineOptions{Limit: 100, Cursor: first.NextCursor})
				if queryErr != nil {
					b.Fatal(queryErr)
				}
				if len(page.Items) != 100 {
					b.Fatalf("timeline rows=%d want 100", len(page.Items))
				}
			}
			b.ReportMetric(float64(rowCount), "history_rows")
		})
	}
}

func BenchmarkV12GlobalSearch(b *testing.B) {
	for _, rowCount := range []int{1_000, 10_000, 100_000} {
		b.Run(fmt.Sprintf("rows_%d", rowCount), func(b *testing.B) {
			store, ctx := newV12PerformanceStore(b)
			seedSearchEntries(b, ctx, store, rowCount)
			if _, err := store.pool.Exec(ctx, "ANALYZE search_entries"); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				results, err := store.Search(ctx, "labserver", 50)
				if err != nil {
					b.Fatal(err)
				}
				if len(results) != 50 {
					b.Fatalf("search results=%d want 50", len(results))
				}
			}
			b.ReportMetric(float64(rowCount), "history_rows")
		})
	}
}

func TestV12RepresentativeQueryPlans(t *testing.T) {
	store, ctx := newV12PerformanceStore(t)
	seedV12PerformanceIdentity(t, ctx, store)
	seedDNSAttributionEvidence(t, ctx, store, 10_000)
	seedInvestigationEvidence(t, ctx, store, 10_000)
	seedAssetRoleTimeline(t, ctx, store, 10_000)
	seedSearchEntries(t, ctx, store, 100_000)
	if _, err := store.pool.Exec(ctx, "ANALYZE domain_attribution_evidence, investigation_evidence, asset_role_changes, search_entries"); err != nil {
		t.Fatal(err)
	}

	plans := []struct {
		name, query, expectedIndex string
		arguments                  []any
	}{
		{name: "dns-attribution", query: dnsAttributionBenchmarkQuery, expectedIndex: "domain_attribution_client_ip_time_idx", arguments: []any{"sensor-performance", "192.168.50.10", "203.0.113.7", "asset-performance", performanceBaseTime}},
		{name: "investigation-evidence", query: `SELECT id,evidence_type,resource_id,summary,confidence,source,metadata,observed_at FROM investigation_evidence WHERE investigation_id=$1 AND ($2::timestamptz IS NULL OR (observed_at,id)<($2,$3)) ORDER BY observed_at DESC,id DESC LIMIT $4`, expectedIndex: "investigation_evidence_case_time_idx", arguments: []any{"investigation-performance", nil, "", 101}},
		{name: "asset-timeline", query: assetTimelinePlanQuery, expectedIndex: "asset_role_changes_asset_time_idx", arguments: []any{"asset-performance", nil, "", performanceBaseTime.Add(-2 * time.Minute), nil, []string{}, 101}},
		{name: "global-search", query: globalSearchPlanQuery, expectedIndex: "search_entries_vector_idx", arguments: []any{"rareneedle", 50}},
	}
	for _, test := range plans {
		t.Run(test.name, func(t *testing.T) {
			plan := explainPlan(t, ctx, store, test.query, test.arguments...)
			t.Logf("PostgreSQL 18 plan for the representative fixture:\n%s", plan)
			if !strings.Contains(plan, "Limit ") || !strings.Contains(plan, "Execution Time:") {
				t.Fatalf("plan did not retain a bounded top-level query:\n%s", plan)
			}
			if test.expectedIndex != "" && !strings.Contains(plan, test.expectedIndex) {
				t.Fatalf("plan did not use %s:\n%s", test.expectedIndex, plan)
			}
		})
	}
}

func TestV12AssetTimelineUsesAssetIndexesWithLargeUnrelatedHistory(t *testing.T) {
	store, ctx := newV12PerformanceStore(t)
	seedV12PerformanceIdentity(t, ctx, store)
	const unrelatedRows = 50_000
	if _, err := store.pool.Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen)
		VALUES('asset-timeline-unrelated','Unrelated timeline asset',1,'performance fixture',$1,$1)`, performanceBaseTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `INSERT INTO scan_runs(id,sensor_id,initiator,profile,authorized_scope,status,started_at)
		VALUES('scan-timeline-unrelated','sensor-performance','performance-fixture','routine','192.168.50.0/24','completed',$1)`, performanceBaseTime); err != nil {
		t.Fatal(err)
	}
	detectionColumns := []string{"id", "rule_id", "asset_id", "title", "severity", "confidence", "why", "recommendation", "evidence", "dedup_key", "first_occurrence", "last_occurrence", "occurrence_count"}
	inserted, err := store.pool.CopyFrom(ctx, pgx.Identifier{"detections"}, detectionColumns, pgx.CopyFromSlice(unrelatedRows, func(index int) ([]any, error) {
		return []any{fmt.Sprintf("timeline-unrelated-detection-%d", index), "performance.timeline", "asset-timeline-unrelated", "Unrelated timeline detection", "low", 0.5, "performance fixture", "performance fixture", []byte(`[]`), fmt.Sprintf("timeline-unrelated-dedup-%d", index), performanceBaseTime, performanceBaseTime, 1}, nil
	}))
	if err != nil || inserted != unrelatedRows {
		t.Fatalf("seed unrelated detections inserted=%d want=%d err=%v", inserted, unrelatedRows, err)
	}
	differenceColumns := []string{"id", "scan_id", "asset_id", "difference_type", "summary", "before_state", "after_state", "observed_at"}
	inserted, err = store.pool.CopyFrom(ctx, pgx.Identifier{"scan_differences"}, differenceColumns, pgx.CopyFromSlice(unrelatedRows, func(index int) ([]any, error) {
		return []any{fmt.Sprintf("timeline-unrelated-difference-%d", index), "scan-timeline-unrelated", "asset-timeline-unrelated", "new-port", fmt.Sprintf("Unrelated timeline difference %d", index), []byte(`{}`), []byte(`{}`), performanceBaseTime}, nil
	}))
	if err != nil || inserted != unrelatedRows {
		t.Fatalf("seed unrelated scan differences inserted=%d want=%d err=%v", inserted, unrelatedRows, err)
	}
	if _, err := store.pool.Exec(ctx, "ANALYZE detections, scan_differences"); err != nil {
		t.Fatal(err)
	}
	plan := explainPlan(t, ctx, store, assetTimelinePlanQuery, "asset-performance", nil, "", nil, nil, []string{}, 101)
	t.Logf("large unrelated-history asset-timeline plan:\n%s", plan)
	for _, index := range []string{"detections_asset_time_idx", "scan_differences_asset_time_idx"} {
		if !strings.Contains(plan, index) {
			t.Fatalf("asset timeline did not use %s:\n%s", index, plan)
		}
	}
	for _, sequentialScan := range []string{"Seq Scan on detections", "Seq Scan on scan_differences"} {
		if strings.Contains(plan, sequentialScan) {
			t.Fatalf("asset timeline regressed to %s:\n%s", sequentialScan, plan)
		}
	}
}

func TestV12SharedDestinationLookupUsesBoundedDomainIndex(t *testing.T) {
	store, ctx := newV12PerformanceStore(t)
	seedV12PerformanceIdentity(t, ctx, store)

	const (
		recordCount = 50_000
		resolvedIP  = "203.0.113.77"
		current     = "cdn.shared.test"
	)
	columns := []string{"id", "asset_id", "sensor_id", "observed_domain", "normalized_domain", "resolved_ip", "flow_time", "attribution_source", "confidence", "basis"}
	inserted, err := store.pool.CopyFrom(ctx, pgx.Identifier{"domain_attribution_evidence"}, columns, pgx.CopyFromSlice(recordCount, func(index int) ([]any, error) {
		return []any{
			fmt.Sprintf("shared-domain-evidence-%d", index), "asset-performance", "sensor-performance",
			current, current, resolvedIP, performanceBaseTime.Add(-time.Duration(index) * time.Millisecond),
			"performance-fixture", 0.9, "same-IP same-domain performance evidence",
		}, nil
	}))
	if err != nil || inserted != recordCount {
		t.Fatalf("seed shared-domain attribution inserted=%d want=%d err=%v", inserted, recordCount, err)
	}
	if _, err := store.pool.Exec(ctx, "ANALYZE domain_attribution_evidence"); err != nil {
		t.Fatal(err)
	}

	var shared bool
	if err := store.pool.QueryRow(ctx, sharedDestinationAttributionQuery, "sensor-performance", resolvedIP, current, performanceBaseTime).Scan(&shared); err != nil {
		t.Fatal(err)
	}
	if shared {
		t.Fatal("same-IP same-domain history was incorrectly classified as shared")
	}

	plan := explainPlan(t, ctx, store, sharedDestinationAttributionQuery, "sensor-performance", resolvedIP, current, performanceBaseTime)
	t.Logf("same-domain shared-destination plan:\n%s", plan)
	if !strings.Contains(plan, "domain_attribution_shared_domain_time_idx") {
		t.Fatalf("shared-destination lookup did not use the composite domain index:\n%s", plan)
	}
	if strings.Contains(plan, "Seq Scan on domain_attribution_evidence") || strings.Contains(plan, "normalized_domain <>") {
		t.Fatalf("shared-destination lookup regressed to an unbounded same-domain filter:\n%s", plan)
	}

	const different = "other.shared.test"
	if _, err := store.pool.Exec(ctx, `INSERT INTO domain_attribution_evidence
		(id,asset_id,sensor_id,observed_domain,normalized_domain,resolved_ip,flow_time,attribution_source,confidence,basis)
		VALUES('shared-domain-different','asset-performance','sensor-performance',$1,$1,$2,$3,'performance-fixture',0.9,'different-domain correctness evidence')`, different, resolvedIP, performanceBaseTime); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{current, different} {
		if err := store.pool.QueryRow(ctx, sharedDestinationAttributionQuery, "sensor-performance", resolvedIP, domain, performanceBaseTime).Scan(&shared); err != nil {
			t.Fatal(err)
		}
		if !shared {
			t.Fatalf("same IP with domain %q did not detect the other normalized domain", domain)
		}
	}
}

var performanceBaseTime = time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC)

func newV12PerformanceStore(tb testing.TB) (*Store, context.Context) {
	tb.Helper()
	databaseURL := os.Getenv(v12IntegrationDatabaseEnvironment)
	if databaseURL == "" {
		tb.Skip(v12IntegrationDatabaseEnvironment + " is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		tb.Fatal(err)
	}
	schema := fmt.Sprintf("performance_%d_%d", time.Now().UnixNano(), performanceSchemaSequence.Add(1))
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quotedSchema); err != nil {
		admin.Close()
		tb.Fatal(err)
	}
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		admin.Close()
		tb.Fatal(err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	store, err := Open(ctx, config.Database{URL: parsed.String(), MaxConnections: 4})
	if err != nil {
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+quotedSchema+" CASCADE")
		admin.Close()
		tb.Fatal(err)
	}
	if err := Migrate(ctx, store.pool); err != nil {
		store.Close()
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+quotedSchema+" CASCADE")
		admin.Close()
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		store.Close()
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+quotedSchema+" CASCADE")
		admin.Close()
	})
	return store, ctx
}

func seedV12PerformanceIdentity(tb testing.TB, ctx context.Context, store *Store) {
	tb.Helper()
	if _, err := store.pool.Exec(ctx, `INSERT INTO sensors(id,name,version) VALUES('sensor-performance','Performance fixture','1.2.0')`); err != nil {
		tb.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `INSERT INTO assets(id,display_name,device_type,identity_confidence,confidence_reason,first_seen,last_seen,role)
		VALUES('asset-performance','Performance asset','server',1,'synthetic benchmark fixture',$1,$1,'server')`, performanceBaseTime); err != nil {
		tb.Fatal(err)
	}
}

func seedDNSAttributionEvidence(tb testing.TB, ctx context.Context, store *Store, count int) {
	tb.Helper()
	columns := []string{"id", "event_id", "flow_id", "asset_id", "sensor_id", "client_ip", "observed_domain", "normalized_domain", "public_suffix", "registrable_domain", "subdomain", "resolved_ip", "resolution_time", "ttl_seconds", "expires_at", "flow_time", "attribution_source", "confidence", "basis", "selected", "shared_destination"}
	inserted, err := store.pool.CopyFrom(ctx, pgx.Identifier{"domain_attribution_evidence"}, columns, pgx.CopyFromSlice(count, func(index int) ([]any, error) {
		observedAt := performanceBaseTime.Add(-time.Duration(index) * time.Second)
		domain := fmt.Sprintf("host-%d.example.test", index)
		resolvedIP := fmt.Sprintf("203.0.113.%d", index%250+1)
		return []any{fmt.Sprintf("domain-evidence-%d", index), nil, nil, "asset-performance", "sensor-performance", "192.168.50.10", domain, domain, "test", "example.test", fmt.Sprintf("host-%d", index), resolvedIP, observedAt, 86_400, performanceBaseTime.Add(24 * time.Hour), observedAt, "client-scoped-dns", 0.9, "synthetic benchmark evidence", index%250 == 6, false}, nil
	}))
	if err != nil || inserted != int64(count) {
		tb.Fatalf("seed DNS attribution inserted=%d want=%d err=%v", inserted, count, err)
	}
}

func seedInvestigationEvidence(tb testing.TB, ctx context.Context, store *Store, count int) {
	tb.Helper()
	if _, err := store.pool.Exec(ctx, `INSERT INTO investigations(id,title,status,risk_score,confidence,primary_asset_id,primary_destination,first_seen,last_seen,occurrence_count,correlation_key,summary,score_breakdown,recommended_actions,suppressed)
		VALUES('investigation-performance','Synthetic performance investigation','open',72,0.9,'asset-performance','example.test',$1,$1,$2,'performance-correlation','Synthetic benchmark evidence','[]','[]',false)`, performanceBaseTime, count); err != nil {
		tb.Fatal(err)
	}
	columns := []string{"id", "investigation_id", "evidence_type", "resource_id", "detection_id", "flow_id", "event_id", "summary", "confidence", "source", "metadata", "observed_at"}
	inserted, err := store.pool.CopyFrom(ctx, pgx.Identifier{"investigation_evidence"}, columns, pgx.CopyFromSlice(count, func(index int) ([]any, error) {
		return []any{fmt.Sprintf("investigation-evidence-%d", index), "investigation-performance", "observation", fmt.Sprintf("resource-%d", index), nil, nil, nil, fmt.Sprintf("Synthetic evidence row %d", index), 0.9, "performance-fixture", []byte(`{"synthetic":true}`), performanceBaseTime.Add(-time.Duration(index) * time.Second)}, nil
	}))
	if err != nil || inserted != int64(count) {
		tb.Fatalf("seed investigation evidence inserted=%d want=%d err=%v", inserted, count, err)
	}
}

func seedAssetRoleTimeline(tb testing.TB, ctx context.Context, store *Store, count int) {
	tb.Helper()
	columns := []string{"id", "asset_id", "previous_role", "new_role", "actor", "reason", "occurred_at"}
	inserted, err := store.pool.CopyFrom(ctx, pgx.Identifier{"asset_role_changes"}, columns, pgx.CopyFromSlice(count, func(index int) ([]any, error) {
		return []any{fmt.Sprintf("role-change-%d", index), "asset-performance", "unknown", "server", "performance-fixture", fmt.Sprintf("Synthetic timeline row %d", index), performanceBaseTime.Add(-time.Duration(index) * time.Second)}, nil
	}))
	if err != nil || inserted != int64(count) {
		tb.Fatalf("seed timeline inserted=%d want=%d err=%v", inserted, count, err)
	}
}

func seedSearchEntries(tb testing.TB, ctx context.Context, store *Store, count int) {
	tb.Helper()
	columns := []string{"resource_type", "resource_id", "title", "subtitle", "route", "terms", "occurred_at"}
	inserted, err := store.pool.CopyFrom(ctx, pgx.Identifier{"search_entries"}, columns, pgx.CopyFromSlice(count, func(index int) ([]any, error) {
		keyword := "homedevice"
		if index == 0 {
			keyword = "rareneedle"
		} else if index%10 == 0 {
			keyword = "labserver"
		}
		id := fmt.Sprintf("search-asset-%06d", index)
		return []any{"asset", id, fmt.Sprintf("Synthetic asset %d", index), "Performance fixture", "#assets?id=" + id, strings.Join([]string{id, keyword, fmt.Sprintf("192.168.%d.%d", index/250%250, index%250+1)}, " "), performanceBaseTime.Add(-time.Duration(index) * time.Second)}, nil
	}))
	if err != nil || inserted != int64(count) {
		tb.Fatalf("seed search inserted=%d want=%d err=%v", inserted, count, err)
	}
}

func explainPlan(tb testing.TB, ctx context.Context, store *Store, query string, arguments ...any) string {
	tb.Helper()
	rows, err := store.pool.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) "+query, arguments...)
	if err != nil {
		tb.Fatal(err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			tb.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		tb.Fatal(err)
	}
	return strings.Join(lines, "\n")
}
