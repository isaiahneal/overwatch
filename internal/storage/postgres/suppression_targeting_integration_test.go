package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

type suppressionTargetFixture struct {
	investigationID   string
	correlationKey    string
	assetID           string
	ruleID            string
	destinationIP     string
	registrableDomain string
	asn               string
	ja4               string
	unrelatedID       string
	unrelatedUpdated  time.Time
}

func TestV12TargetedSuppressionRecomputationCoversEveryScope(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	fixture := installSuppressionTargetFixture(t, ctx, store)
	policyTime := store.currentTime()

	tests := []struct {
		name       string
		scope      string
		matchValue string
	}{
		{name: "investigation-id", scope: "investigation", matchValue: fixture.investigationID},
		{name: "investigation-correlation-key", scope: "investigation", matchValue: fixture.correlationKey},
		{name: "rule", scope: "rule", matchValue: fixture.ruleID},
		{name: "asset", scope: "asset", matchValue: fixture.assetID},
		{name: "destination-ip", scope: "destination-ip", matchValue: fixture.destinationIP},
		{name: "registrable-domain", scope: "registrable-domain", matchValue: fixture.registrableDomain},
		{name: "asn", scope: "asn", matchValue: fixture.asn},
		{name: "ja4", scope: "ja4", matchValue: fixture.ja4},
		{name: "asset-rule", scope: "asset-rule", matchValue: fixture.assetID + "|" + fixture.ruleID},
		{name: "asset-destination", scope: "asset-destination", matchValue: fixture.assetID + "|" + fixture.destinationIP},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expiresAt := policyTime.Add(time.Hour)
			created, err := store.CreateSuppression(ctx, contracts.Suppression{
				Scope: test.scope, MatchValue: test.matchValue, Reason: "targeted create/delete fixture", Actor: "integration", ExpiresAt: &expiresAt,
			})
			if err != nil {
				t.Fatal(err)
			}
			assertSuppressionTargetState(t, ctx, store, fixture, true)
			if err := store.DeleteSuppression(ctx, created.ID, "integration"); err != nil {
				t.Fatal(err)
			}
			assertSuppressionTargetState(t, ctx, store, fixture, false)

			expiring, err := store.CreateSuppression(ctx, contracts.Suppression{
				Scope: test.scope, MatchValue: test.matchValue, Reason: "targeted expiry fixture", Actor: "integration", ExpiresAt: &expiresAt,
			})
			if err != nil {
				t.Fatal(err)
			}
			assertSuppressionTargetState(t, ctx, store, fixture, true)
			if _, err := store.Pool().Exec(ctx, `UPDATE suppressions SET created_at=$2,expires_at=$3 WHERE id=$1`, expiring.ID, policyTime.Add(-2*time.Hour), policyTime.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := store.refreshInvestigationSuppressions(ctx); err != nil {
				t.Fatal(err)
			}
			assertSuppressionTargetState(t, ctx, store, fixture, false)
		})
	}
}

func TestV12TargetedSuppressionRecomputationSkipsHundredThousandUnrelatedInvestigations(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	const unrelatedCount = 100_000
	policyTime := store.currentTime()
	unrelatedUpdated := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES
		('asset-suppression-scale-target','Target asset',1,'fixture',$1,$1),
		('asset-suppression-scale-unrelated','Unrelated asset',1,'fixture',$1,$1)`, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_asset_id,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed,updated_at)
		VALUES ('investigation-suppression-scale-target','Target investigation','open',25,1,
			'asset-suppression-scale-target','203.0.113.210',$1,$1,'correlation-suppression-scale-target',
			'Targeted suppression scale fixture','[]'::jsonb,'[]'::jsonb,false,$1)`, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_asset_id,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed,updated_at)
		SELECT 'investigation-suppression-unrelated-'||lpad(item::text,6,'0'),'Unrelated investigation','open',25,1,
			'asset-suppression-scale-unrelated','198.51.100.210',$1,$1,
			'correlation-suppression-unrelated-'||lpad(item::text,6,'0'),
			'Unrelated suppression scale fixture','[]'::jsonb,'[]'::jsonb,false,$2
		FROM generate_series(1,$3) AS item`, policyTime, unrelatedUpdated, unrelatedCount); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO detections(
			id,rule_id,asset_id,title,severity,confidence,why,recommendation,evidence,dedup_key,
			first_occurrence,last_occurrence,metadata)
		VALUES ('detection-suppression-scale-target','network.targeted_suppression_scale','asset-suppression-scale-target',
			'Target detection','medium',1,'fixture','inspect','[]'::jsonb,'dedup-suppression-scale-target',$1,$1,
			'{"destination_ip":"203.0.113.210","destination_domain":"target.example.test","registrable_domain":"example.test","destination_asn":64570,"ja4":"target-scale-ja4","subject":"target.example.test"}'::jsonb)`, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO detections(
			id,rule_id,asset_id,title,severity,confidence,why,recommendation,evidence,dedup_key,
			first_occurrence,last_occurrence,metadata)
		SELECT 'detection-suppression-unrelated-'||lpad(item::text,6,'0'),'network.unrelated_suppression_scale',
			'asset-suppression-scale-unrelated','Unrelated detection','medium',1,'fixture','inspect','[]'::jsonb,
			'dedup-suppression-unrelated-'||lpad(item::text,6,'0'),$1,$1,
			'{"destination_ip":"198.51.100.210","destination_domain":"unrelated.example.test","registrable_domain":"unrelated.test","destination_asn":64571,"ja4":"unrelated-scale-ja4","subject":"unrelated.example.test"}'::jsonb
		FROM generate_series(1,$2) AS item`, policyTime, unrelatedCount); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigation_evidence(
			id,investigation_id,evidence_type,resource_id,detection_id,summary,confidence,source,metadata,observed_at)
		VALUES ('evidence-suppression-scale-target','investigation-suppression-scale-target','detection',
			'detection-suppression-scale-target','detection-suppression-scale-target','Target evidence',1,'integration','{}'::jsonb,$1)`, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigation_evidence(
			id,investigation_id,evidence_type,resource_id,detection_id,summary,confidence,source,metadata,observed_at)
		SELECT 'evidence-suppression-unrelated-'||lpad(item::text,6,'0'),
			'investigation-suppression-unrelated-'||lpad(item::text,6,'0'),'detection',
			'detection-suppression-unrelated-'||lpad(item::text,6,'0'),
			'detection-suppression-unrelated-'||lpad(item::text,6,'0'),
			'Unrelated evidence',1,'integration','{}'::jsonb,$1
		FROM generate_series(1,$2) AS item`, policyTime, unrelatedCount); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `ANALYZE investigations,detections,investigation_evidence`); err != nil {
		t.Fatal(err)
	}

	planCases := []struct {
		change    suppressionChange
		wantIndex string
	}{
		{change: suppressionChange{scope: "rule", matchValue: "network.targeted_suppression_scale"}, wantIndex: "detections_suppression_rule_idx"},
		{change: suppressionChange{scope: "asset", matchValue: "asset-suppression-scale-target"}, wantIndex: "detections_suppression_asset_rule_idx"},
		{change: suppressionChange{scope: "destination-ip", matchValue: "203.0.113.210"}, wantIndex: "detections_suppression_destination_ip_idx"},
		{change: suppressionChange{scope: "registrable-domain", matchValue: "example.test"}, wantIndex: "detections_suppression_registrable_domain_idx"},
		{change: suppressionChange{scope: "asn", matchValue: "64570"}, wantIndex: "detections_suppression_asn_idx"},
		{change: suppressionChange{scope: "ja4", matchValue: "target-scale-ja4"}, wantIndex: "detections_suppression_ja4_idx"},
		{change: suppressionChange{scope: "asset-rule", matchValue: "asset-suppression-scale-target|network.targeted_suppression_scale"}, wantIndex: "detections_suppression_asset_rule_idx"},
		{change: suppressionChange{scope: "asset-destination", matchValue: "asset-suppression-scale-target|203.0.113.210"}, wantIndex: "detections_suppression_asset_destination_idx"},
	}
	for _, planCase := range planCases {
		query, arguments, ok := suppressionAffectedInvestigationQuery(planCase.change, "", suppressionCandidateBatchSize)
		if !ok {
			t.Fatalf("targeted %s suppression did not produce a candidate query", planCase.change.scope)
		}
		plan := explainPlan(t, ctx, store, query, arguments...)
		if !strings.Contains(plan, planCase.wantIndex) || !strings.Contains(plan, "investigation_evidence_detection_investigation_idx") || strings.Contains(plan, "Seq Scan on detections") || strings.Contains(plan, "Seq Scan on investigation_evidence") || strings.Contains(plan, "Seq Scan on investigations") {
			t.Fatalf("targeted %s suppression plan crossed unrelated history:\n%s", planCase.change.scope, plan)
		}
	}
	change := planCases[0].change

	assertUnrelatedUnchanged := func() {
		t.Helper()
		var changed int
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM investigations WHERE id LIKE 'investigation-suppression-unrelated-%' AND updated_at<>$1`, unrelatedUpdated).Scan(&changed); err != nil {
			t.Fatal(err)
		}
		if changed != 0 {
			t.Fatalf("suppression recomputation updated %d of %d unrelated investigations", changed, unrelatedCount)
		}
	}
	assertTargetSuppressed := func(want bool) {
		t.Helper()
		var suppressed bool
		if err := store.Pool().QueryRow(ctx, `SELECT suppressed FROM investigations WHERE id='investigation-suppression-scale-target'`).Scan(&suppressed); err != nil {
			t.Fatal(err)
		}
		if suppressed != want {
			t.Fatalf("target suppressed=%t want=%t", suppressed, want)
		}
		assertUnrelatedUnchanged()
	}

	expiresAt := policyTime.Add(time.Hour)
	created, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: change.scope, MatchValue: change.matchValue, Reason: "100k unrelated create/delete fixture", Actor: "integration", ExpiresAt: &expiresAt})
	if err != nil {
		t.Fatal(err)
	}
	assertTargetSuppressed(true)
	if err := store.DeleteSuppression(ctx, created.ID, "integration"); err != nil {
		t.Fatal(err)
	}
	assertTargetSuppressed(false)
	expiring, err := store.CreateSuppression(ctx, contracts.Suppression{Scope: change.scope, MatchValue: change.matchValue, Reason: "100k unrelated expiry fixture", Actor: "integration", ExpiresAt: &expiresAt})
	if err != nil {
		t.Fatal(err)
	}
	assertTargetSuppressed(true)
	if _, err := store.Pool().Exec(ctx, `UPDATE suppressions SET created_at=$2,expires_at=$3 WHERE id=$1`, expiring.ID, policyTime.Add(-2*time.Hour), policyTime.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.refreshInvestigationSuppressions(ctx); err != nil {
		t.Fatal(err)
	}
	assertTargetSuppressed(false)
}

func TestV13AssetDestinationSuppressionSkipsHundredThousandSameAssetDestinations(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	const (
		unrelatedCount   = 100_000
		assetID          = "asset-suppression-same-asset-scale"
		targetAddress    = "203.0.113.241"
		unrelatedAddress = "198.51.100.241"
	)
	policyTime := store.currentTime()
	unrelatedUpdated := time.Date(2002, 3, 4, 5, 6, 7, 0, time.UTC)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen)
		VALUES($1,'Same-asset destination scale fixture',1,'fixture',$2,$2)`, assetID, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_asset_id,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed,updated_at)
		VALUES ('investigation-suppression-same-asset-target','Target investigation','open',25,1,
			$1,$2,$3,$3,'correlation-suppression-same-asset-target',
			'Targeted same-asset suppression fixture','[]'::jsonb,'[]'::jsonb,false,$3)`, assetID, targetAddress, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_asset_id,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed,updated_at)
		SELECT 'investigation-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),
			'Unrelated same-asset investigation','open',25,1,$1,$2,$3,$3,
			'correlation-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),
			'Unrelated same-asset suppression fixture','[]'::jsonb,'[]'::jsonb,false,$4
		FROM generate_series(1,$5) AS item`, assetID, unrelatedAddress, policyTime, unrelatedUpdated, unrelatedCount); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO detections(
			id,rule_id,asset_id,title,severity,confidence,why,recommendation,evidence,dedup_key,
			first_occurrence,last_occurrence,metadata)
		VALUES ('detection-suppression-same-asset-target','network.same_asset_destination_scale',$1,
			'Target detection','medium',1,'fixture','inspect','[]'::jsonb,
			'dedup-suppression-same-asset-target',$3,$3,
			jsonb_build_object('destination_ip',$2::text,'subject',$2::text))`, assetID, targetAddress, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO detections(
			id,rule_id,asset_id,title,severity,confidence,why,recommendation,evidence,dedup_key,
			first_occurrence,last_occurrence,metadata)
		SELECT 'detection-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),
			'network.same_asset_destination_scale',$1,'Unrelated detection','medium',1,'fixture','inspect','[]'::jsonb,
			'dedup-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),$3,$3,
			jsonb_build_object('destination_ip',$2::text,'subject',$2::text)
		FROM generate_series(1,$4) AS item`, assetID, unrelatedAddress, policyTime, unrelatedCount); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigation_evidence(
			id,investigation_id,evidence_type,resource_id,detection_id,summary,confidence,source,metadata,observed_at)
		VALUES ('evidence-suppression-same-asset-target','investigation-suppression-same-asset-target','detection',
			'detection-suppression-same-asset-target','detection-suppression-same-asset-target',
			'Target evidence',1,'integration','{}'::jsonb,$1)`, policyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigation_evidence(
			id,investigation_id,evidence_type,resource_id,detection_id,summary,confidence,source,metadata,observed_at)
		SELECT 'evidence-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),
			'investigation-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),'detection',
			'detection-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),
			'detection-suppression-same-asset-unrelated-'||lpad(item::text,6,'0'),
			'Unrelated evidence',1,'integration','{}'::jsonb,$1
		FROM generate_series(1,$2) AS item`, policyTime, unrelatedCount); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `ANALYZE investigations,detections,investigation_evidence`); err != nil {
		t.Fatal(err)
	}

	change := suppressionChange{scope: "asset-destination", matchValue: assetID + "|" + targetAddress}
	query, arguments, ok := suppressionAffectedInvestigationQuery(change, "", suppressionCandidateBatchSize)
	if !ok {
		t.Fatal("asset-destination suppression did not produce a candidate query")
	}
	plan := explainPlan(t, ctx, store, query, arguments...)
	t.Logf("same-asset asset-destination suppression plan:\n%s", plan)
	if !strings.Contains(plan, "detections_suppression_asset_destination_idx") ||
		!strings.Contains(plan, "investigation_evidence_detection_investigation_idx") ||
		strings.Contains(plan, "Seq Scan on detections") ||
		strings.Contains(plan, "Seq Scan on investigation_evidence") ||
		strings.Contains(plan, "Seq Scan on investigations") {
		t.Fatalf("asset-destination suppression plan crossed 100k same-asset destinations:\n%s", plan)
	}

	assertUnrelatedUnchanged := func() {
		t.Helper()
		var changed int
		if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM investigations
			WHERE id LIKE 'investigation-suppression-same-asset-unrelated-%' AND updated_at<>$1`, unrelatedUpdated).Scan(&changed); err != nil {
			t.Fatal(err)
		}
		if changed != 0 {
			t.Fatalf("asset-destination recomputation updated %d of %d same-asset unrelated investigations", changed, unrelatedCount)
		}
	}
	assertTargetSuppressed := func(want bool) {
		t.Helper()
		var risk int
		var suppressed bool
		if err := store.Pool().QueryRow(ctx, `SELECT risk_score,suppressed FROM investigations
			WHERE id='investigation-suppression-same-asset-target'`).Scan(&risk, &suppressed); err != nil {
			t.Fatal(err)
		}
		if suppressed != want || (want && risk != 0) || (!want && risk == 0) {
			t.Fatalf("same-asset target risk=%d suppressed=%t want_suppressed=%t", risk, suppressed, want)
		}
		assertUnrelatedUnchanged()
	}

	created, err := store.CreateSuppression(ctx, contracts.Suppression{
		Scope: change.scope, MatchValue: change.matchValue, Reason: "same-asset targeted scale fixture", Actor: "integration",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertTargetSuppressed(true)
	if err := store.DeleteSuppression(ctx, created.ID, "integration"); err != nil {
		t.Fatal(err)
	}
	assertTargetSuppressed(false)
}

func TestV13SuppressionIndexesPreserveLiveCandidateParity(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	policyTime := store.currentTime()
	expiresAt := policyTime.Add(time.Hour)
	longSubject := strings.Repeat("x", 511) + "界" + strings.Repeat("y", 88)
	boundedSubject := strings.Repeat("x", 511) + "界"
	oversizedValue := strings.Repeat("x", maximumSuppressionMatchValueBytes+1)
	oversizedDomain := strings.Repeat("a", 512) + strings.Repeat("b", maximumSuppressionMatchValueBytes-511)
	boundedDomain := strings.Repeat("a", 512)
	tests := []struct {
		name           string
		assetID        string
		scope          string
		metadata       map[string]any
		matchValue     string
		wantCandidate  bool
		wantSuppressed bool
	}{
		{
			name:          "bounded-512-rune-primary-destination",
			assetID:       "asset-suppression-long-destination",
			scope:         "asset-destination",
			metadata:      map[string]any{"subject": longSubject},
			matchValue:    "asset-suppression-long-destination|" + boundedSubject,
			wantCandidate: true, wantSuppressed: true,
		},
		{
			name:          "ipv4-mapped-ipv6-unmap",
			assetID:       "asset-suppression-mapped-address",
			scope:         "asset-destination",
			metadata:      map[string]any{"destination_ip": "0:0:0:0:0:ffff:c000:201"},
			matchValue:    "asset-suppression-mapped-address|192.0.2.1",
			wantCandidate: true, wantSuppressed: true,
		},
		{
			name:          "go-trim-space-domain",
			assetID:       "asset-suppression-trim-space",
			scope:         "asset-destination",
			metadata:      map[string]any{"subject": "\tExample.COM\t"},
			matchValue:    "asset-suppression-trim-space|example.com",
			wantCandidate: true, wantSuppressed: true,
		},
		{
			name:          "destination-ip-unicode-blank-primary",
			assetID:       "asset-suppression-destination-ip-unicode-blank",
			scope:         "destination-ip",
			metadata:      map[string]any{"destination_ip": "\u00a0", "subject": "203.0.113.9"},
			matchValue:    "203.0.113.9",
			wantCandidate: true, wantSuppressed: true,
		},
		{
			name:          "registrable-domain-unicode-blank-primary",
			assetID:       "asset-suppression-registrable-unicode-blank",
			scope:         "registrable-domain",
			metadata:      map[string]any{"registrable_domain": "\u00a0", "destination_domain": "fallback.example.test"},
			matchValue:    "fallback.example.test",
			wantCandidate: true, wantSuppressed: true,
		},
		{
			name:           "destination-ip-oversized-primary-blocks-fallback",
			assetID:        "asset-suppression-destination-ip-oversized-primary",
			scope:          "destination-ip",
			metadata:       map[string]any{"destination_ip": oversizedValue, "subject": "203.0.113.10"},
			matchValue:     "203.0.113.10",
			wantCandidate:  false,
			wantSuppressed: false,
		},
		{
			name:           "destination-ip-oversized-domain-keeps-bounded-primary",
			assetID:        "asset-suppression-destination-domain-bounded-primary",
			scope:          "destination-ip",
			metadata:       map[string]any{"destination_domain": oversizedDomain},
			matchValue:     boundedDomain,
			wantCandidate:  true,
			wantSuppressed: true,
		},
		{
			name:           "registrable-domain-oversized-primary-blocks-fallback",
			assetID:        "asset-suppression-registrable-oversized-primary",
			scope:          "registrable-domain",
			metadata:       map[string]any{"registrable_domain": oversizedValue, "destination_domain": "fallback-oversized.example.test"},
			matchValue:     "fallback-oversized.example.test",
			wantCandidate:  false,
			wantSuppressed: false,
		},
	}
	for _, test := range tests {
		if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen)
			VALUES($1,$1,1,'fixture',$2,$2)`, test.assetID, policyTime); err != nil {
			t.Fatal(err)
		}
		tx, err := store.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := upsertDetectionWithMetadata(withPolicyTime(ctx, policyTime), tx,
			"network.asset_destination_candidate_parity", "Candidate parity", "medium", 1, test.assetID,
			"candidate parity fixture", "inspect", nil, test.metadata, "candidate-parity-"+test.name, policyTime.Add(-time.Minute)); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var investigationID string
			if err := store.Pool().QueryRow(ctx, `SELECT id FROM investigations WHERE primary_asset_id=$1`, test.assetID).Scan(&investigationID); err != nil {
				t.Fatal(err)
			}
			change := suppressionChange{scope: test.scope, matchValue: test.matchValue}
			query, arguments, ok := suppressionAffectedInvestigationQuery(change, "", suppressionCandidateBatchSize)
			if !ok {
				t.Fatal("candidate parity suppression did not produce a targeted query")
			}
			rows, err := store.Pool().Query(ctx, query, arguments...)
			if err != nil {
				t.Fatal(err)
			}
			ids, err := scanSuppressionAffectedInvestigationIDs(rows, change.scope)
			if err != nil {
				t.Fatal(err)
			}
			wantIDs := []string(nil)
			if test.wantCandidate {
				wantIDs = []string{investigationID}
			}
			if fmt.Sprint(ids) != fmt.Sprint(wantIDs) {
				t.Fatalf("targeted candidate ids=%v want %v", ids, wantIDs)
			}

			created, err := store.CreateSuppression(ctx, contracts.Suppression{
				Scope: change.scope, MatchValue: change.matchValue, Reason: "candidate parity fixture", Actor: "integration", ExpiresAt: &expiresAt,
			})
			if err != nil {
				t.Fatal(err)
			}
			tx, err := store.Pool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := recomputeInvestigationScoresBatched(ctx, tx, []string{investigationID}, nil); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var risk int
			var suppressed bool
			if err := store.Pool().QueryRow(ctx, `SELECT risk_score,suppressed FROM investigations WHERE id=$1`, investigationID).Scan(&risk, &suppressed); err != nil {
				t.Fatal(err)
			}
			if suppressed != test.wantSuppressed || (test.wantSuppressed && risk != 0) {
				t.Fatalf("candidate parity target risk=%d suppressed=%t want_suppressed=%t", risk, suppressed, test.wantSuppressed)
			}
			if err := store.DeleteSuppression(ctx, created.ID, "integration"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func installSuppressionTargetFixture(t *testing.T, ctx context.Context, store *Store) suppressionTargetFixture {
	t.Helper()
	fixture := suppressionTargetFixture{
		investigationID:   "investigation-targeted-suppression",
		correlationKey:    "correlation-targeted-suppression",
		assetID:           "asset-targeted-suppression",
		ruleID:            "network.targeted_suppression",
		destinationIP:     "203.0.113.220",
		registrableDomain: "example.test",
		asn:               "64555",
		ja4:               "t13d1516h2_targeted_suppression",
		unrelatedID:       "investigation-unrelated-suppression",
		unrelatedUpdated:  time.Date(2000, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	observedAt := store.currentTime().Add(-time.Hour)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO assets(id,display_name,identity_confidence,confidence_reason,first_seen,last_seen) VALUES
		($1,$1,1,'fixture',$3,$3),($2,$2,1,'fixture',$3,$3)`, fixture.assetID, "asset-unrelated-suppression", observedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigations(
			id,title,status,risk_score,confidence,primary_asset_id,primary_destination,first_seen,last_seen,
			correlation_key,summary,score_breakdown,recommended_actions,suppressed,updated_at) VALUES
		($1,'Target investigation','open',25,1,$2,$3,$4,$4,$5,'Target suppression fixture','[]'::jsonb,'[]'::jsonb,false,$4),
		($6,'Unrelated investigation','open',25,1,'asset-unrelated-suppression','198.51.100.220',$4,$4,
			'correlation-unrelated-suppression','Unrelated suppression fixture','[]'::jsonb,'[]'::jsonb,false,$7)`,
		fixture.investigationID, fixture.assetID, fixture.destinationIP, observedAt, fixture.correlationKey, fixture.unrelatedID, fixture.unrelatedUpdated); err != nil {
		t.Fatal(err)
	}
	targetMetadata := fmt.Sprintf(`{"destination_ip":%q,"destination_domain":"api.example.test","registrable_domain":%q,"destination_asn":64555,"ja4":%q,"subject":"api.example.test"}`, fixture.destinationIP, fixture.registrableDomain, fixture.ja4)
	if _, err := store.Pool().Exec(ctx, `INSERT INTO detections(
			id,rule_id,asset_id,title,severity,confidence,why,recommendation,evidence,dedup_key,first_occurrence,last_occurrence,metadata) VALUES
		('detection-targeted-suppression',$1,$2,'Target detection','medium',1,'fixture','inspect','[]'::jsonb,'dedup-targeted-suppression',$3,$3,$4::jsonb),
		('detection-unrelated-suppression','network.unrelated_suppression','asset-unrelated-suppression','Unrelated detection','medium',1,
			'fixture','inspect','[]'::jsonb,'dedup-unrelated-suppression',$3,$3,
			'{"destination_ip":"198.51.100.220","destination_domain":"unrelated.test","registrable_domain":"unrelated.test","destination_asn":64556,"ja4":"unrelated-ja4","subject":"unrelated.test"}'::jsonb)`,
		fixture.ruleID, fixture.assetID, observedAt, targetMetadata); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO investigation_evidence(
			id,investigation_id,evidence_type,resource_id,detection_id,summary,confidence,source,metadata,observed_at) VALUES
		('evidence-targeted-suppression',$1,'detection','detection-targeted-suppression','detection-targeted-suppression','Target evidence',1,'integration','{}'::jsonb,$3),
		('evidence-unrelated-suppression',$2,'detection','detection-unrelated-suppression','detection-unrelated-suppression','Unrelated evidence',1,'integration','{}'::jsonb,$3)`, fixture.investigationID, fixture.unrelatedID, observedAt); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func assertSuppressionTargetState(t *testing.T, ctx context.Context, store *Store, fixture suppressionTargetFixture, wantSuppressed bool) {
	t.Helper()
	var risk int
	var suppressed bool
	if err := store.Pool().QueryRow(ctx, `SELECT risk_score,suppressed FROM investigations WHERE id=$1`, fixture.investigationID).Scan(&risk, &suppressed); err != nil {
		t.Fatal(err)
	}
	if suppressed != wantSuppressed || (wantSuppressed && risk != 0) || (!wantSuppressed && risk == 0) {
		t.Fatalf("target risk=%d suppressed=%t want_suppressed=%t", risk, suppressed, wantSuppressed)
	}
	var unrelatedUpdated time.Time
	if err := store.Pool().QueryRow(ctx, `SELECT updated_at FROM investigations WHERE id=$1`, fixture.unrelatedID).Scan(&unrelatedUpdated); err != nil {
		t.Fatal(err)
	}
	if !unrelatedUpdated.Equal(fixture.unrelatedUpdated) {
		t.Fatalf("unrelated investigation was recomputed: updated_at=%s want=%s", unrelatedUpdated, fixture.unrelatedUpdated)
	}
}
