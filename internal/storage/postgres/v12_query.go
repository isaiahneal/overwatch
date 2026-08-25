package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/internal/storage/postgres/sqlcgen"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var assetRoles = map[string]bool{
	"workstation": true, "phone": true, "tablet": true, "server": true,
	"network-device": true, "printer": true, "television": true, "iot": true,
	"gaming-console": true, "unknown": true,
}

const maximumSuppressionMatchValueBytes = 1024

const suppressionScoreBatchSize = 16

const suppressionChangeBatchSize = 200

const suppressionCandidateBatchSize = 200

const suppressionRecomputeAdvisoryLockSQL = "hashtextextended('overwatch.suppression.recompute',0)"

func lockSuppressionRecompute(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+suppressionRecomputeAdvisoryLockSQL+`)`); err != nil {
		return fmt.Errorf("serialize suppression recomputation: %w", err)
	}
	return nil
}

func lockSuppressionCorrelation(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(`+suppressionRecomputeAdvisoryLockSQL+`)`); err != nil {
		return fmt.Errorf("serialize suppression correlation: %w", err)
	}
	return nil
}

func (s *Store) UpdateAssetRole(ctx context.Context, assetID, role, actor, reason string) (contracts.Asset, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if !assetRoles[role] {
		return contracts.Asset{}, fmt.Errorf("%w: unsupported asset role %q", storage.ErrInvalidInput, role)
	}
	if strings.TrimSpace(actor) == "" {
		actor = "operator"
	}
	if len(reason) > 1024 {
		return contracts.Asset{}, fmt.Errorf("%w: role-change reason exceeds 1024 characters", storage.ErrInvalidInput)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return contracts.Asset{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var previous string
	if err := tx.QueryRow(ctx, `SELECT role FROM assets WHERE id=$1 AND merged_into_asset_id IS NULL FOR UPDATE`, assetID).Scan(&previous); err == pgx.ErrNoRows {
		return contracts.Asset{}, storage.ErrNotFound
	} else if err != nil {
		return contracts.Asset{}, fmt.Errorf("lock asset role: %w", err)
	}
	if previous != role {
		if _, err := tx.Exec(ctx, `UPDATE assets SET role=$2,version=version+1 WHERE id=$1`, assetID, role); err != nil {
			return contracts.Asset{}, fmt.Errorf("update asset role: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO asset_role_changes(id,asset_id,previous_role,new_role,actor,reason) VALUES($1,$2,$3,$4,$5,$6)`, ids.New(), assetID, previous, role, actor, reason); err != nil {
			return contracts.Asset{}, fmt.Errorf("audit asset role: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details) VALUES($1,$2,'asset.role.changed','asset',$3,jsonb_build_object('previous_role',$4::text,'new_role',$5::text,'reason',$6::text))`, ids.New(), actor, assetID, previous, role, reason); err != nil {
			return contracts.Asset{}, fmt.Errorf("record asset role audit: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return contracts.Asset{}, err
	}
	return s.GetAsset(ctx, assetID)
}

func (s *Store) AssetTimeline(ctx context.Context, assetID string, options storage.TimelineOptions) (contracts.Page[contracts.TimelineEntry], error) {
	limit := normalizedLimit(options.Limit)
	cursorTime, cursorID, err := decodeCursor(options.Cursor)
	if err != nil {
		return contracts.Page[contracts.TimelineEntry]{}, err
	}
	if _, err := s.GetAsset(ctx, assetID); err != nil {
		return contracts.Page[contracts.TimelineEntry]{}, err
	}
	types := options.Types
	if types == nil {
		types = []string{}
	}
	rows, err := s.pool.Query(ctx, `WITH timeline AS (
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
	ORDER BY occurred_at DESC,id DESC LIMIT $7`, assetID, cursorTime, cursorID, options.From, options.To, types, limit+1)
	if err != nil {
		return contracts.Page[contracts.TimelineEntry]{}, fmt.Errorf("query asset timeline: %w", err)
	}
	defer rows.Close()
	page := contracts.Page[contracts.TimelineEntry]{Items: []contracts.TimelineEntry{}}
	for rows.Next() {
		var item contracts.TimelineEntry
		var metadata []byte
		if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Summary, &item.OccurredAt, &item.Confidence, &item.Source, &item.ResourceID, &metadata); err != nil {
			return page, fmt.Errorf("scan asset timeline: %w", err)
		}
		_ = json.Unmarshal(metadata, &item.Metadata)
		if item.Metadata == nil {
			item.Metadata = map[string]any{}
		}
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) > limit {
		last := page.Items[limit-1]
		page.NextCursor = encodeCursor(last.OccurredAt, last.ID)
		page.Items = page.Items[:limit]
	}
	return page, nil
}

func (s *Store) Search(ctx context.Context, raw string, limit int) ([]contracts.SearchResult, error) {
	query := strings.TrimSpace(raw)
	if query == "" {
		return []contracts.SearchResult{}, nil
	}
	if len(query) > 256 {
		return nil, errors.New("search query exceeds 256 characters")
	}
	limit = normalizedLimit(limit)
	resultLimit := int32(limit) // #nosec G115 -- normalizedLimit bounds this value to 1-200.
	rows, err := sqlcgen.New(s.pool).SearchEntries(ctx, resultLimit, query)
	if err != nil {
		return nil, fmt.Errorf("global search: %w", err)
	}
	items := make([]contracts.SearchResult, 0, len(rows))
	for _, row := range rows {
		items = append(items, contracts.SearchResult{Type: row.ResourceType, ID: row.ResourceID, Title: row.Title, Subtitle: row.Subtitle, Route: row.Route, OccurredAt: optionalSQLCTime(row.OccurredAt)})
	}
	return items, nil
}

func (s *Store) ListInvestigations(ctx context.Context, options storage.ListOptions) (contracts.Page[contracts.Investigation], error) {
	if err := s.refreshInvestigationSuppressions(ctx); err != nil {
		return contracts.Page[contracts.Investigation]{}, err
	}
	limit := normalizedLimit(options.Limit)
	cursorRisk, cursorTime, cursorID, err := decodeInvestigationCursor(options.Cursor)
	if err != nil {
		return contracts.Page[contracts.Investigation]{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT i.id,i.title,i.status,i.risk_score,i.confidence,COALESCE(i.primary_asset_id,''),COALESCE(a.display_name,''),i.primary_destination,i.first_seen,i.last_seen,i.occurrence_count,i.correlation_key,i.summary,i.score_breakdown,i.suppressed,(SELECT count(*) FROM investigation_evidence e WHERE e.investigation_id=i.id),i.recommended_actions
		FROM investigations i LEFT JOIN assets a ON a.id=i.primary_asset_id WHERE ($1='' OR i.status=$1)
		AND ($2::integer IS NULL OR (i.risk_score,i.last_seen,i.id)<($2,$3,$4))
		ORDER BY i.risk_score DESC,i.last_seen DESC,i.id DESC LIMIT $5`, options.Status, cursorRisk, cursorTime, cursorID, limit+1)
	if err != nil {
		return contracts.Page[contracts.Investigation]{}, fmt.Errorf("list investigations: %w", err)
	}
	defer rows.Close()
	page := contracts.Page[contracts.Investigation]{Items: []contracts.Investigation{}}
	for rows.Next() {
		item, err := scanInvestigation(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) > limit {
		last := page.Items[limit-1]
		page.NextCursor = encodeInvestigationCursor(last.RiskScore, last.LastSeen, last.ID)
		page.Items = page.Items[:limit]
	}
	return page, nil
}

type rowScanner interface{ Scan(...any) error }

func scanInvestigation(row rowScanner) (contracts.Investigation, error) {
	var item contracts.Investigation
	var breakdown, actions []byte
	if err := row.Scan(&item.ID, &item.Title, &item.Status, &item.RiskScore, &item.Confidence, &item.PrimaryAssetID, &item.PrimaryAssetName, &item.PrimaryDestination, &item.FirstSeen, &item.LastSeen, &item.OccurrenceCount, &item.CorrelationKey, &item.Summary, &breakdown, &item.Suppressed, &item.EvidenceCount, &actions); err != nil {
		return item, fmt.Errorf("scan investigation: %w", err)
	}
	_ = json.Unmarshal(breakdown, &item.ScoreBreakdown)
	_ = json.Unmarshal(actions, &item.RecommendedActions)
	if item.ScoreBreakdown == nil {
		item.ScoreBreakdown = []contracts.ScoreComponent{}
	}
	if item.RecommendedActions == nil {
		item.RecommendedActions = []string{}
	}
	item.SupportingEvidence = []contracts.InvestigationEvidence{}
	return item, nil
}

func (s *Store) GetInvestigation(ctx context.Context, investigationID string) (contracts.Investigation, error) {
	if err := s.refreshInvestigationSuppressions(ctx); err != nil {
		return contracts.Investigation{}, err
	}
	row := s.pool.QueryRow(ctx, `SELECT i.id,i.title,i.status,i.risk_score,i.confidence,COALESCE(i.primary_asset_id,''),COALESCE(a.display_name,''),i.primary_destination,i.first_seen,i.last_seen,i.occurrence_count,i.correlation_key,i.summary,i.score_breakdown,i.suppressed,(SELECT count(*) FROM investigation_evidence e WHERE e.investigation_id=i.id),i.recommended_actions
		FROM investigations i LEFT JOIN assets a ON a.id=i.primary_asset_id WHERE i.id=$1`, investigationID)
	item, err := scanInvestigation(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || strings.Contains(err.Error(), pgx.ErrNoRows.Error()) {
			return item, storage.ErrNotFound
		}
		return item, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id,evidence_type,resource_id,summary,confidence,source,metadata,observed_at FROM investigation_evidence WHERE investigation_id=$1 ORDER BY observed_at DESC,id DESC LIMIT 200`, investigationID)
	if err != nil {
		return item, err
	}
	defer rows.Close()
	item.SupportingEvidence = []contracts.InvestigationEvidence{}
	for rows.Next() {
		var evidence contracts.InvestigationEvidence
		var metadata []byte
		if err := rows.Scan(&evidence.ID, &evidence.Type, &evidence.ResourceID, &evidence.Summary, &evidence.Confidence, &evidence.Source, &metadata, &evidence.ObservedAt); err != nil {
			return item, err
		}
		_ = json.Unmarshal(metadata, &evidence.Metadata)
		if evidence.Metadata == nil {
			evidence.Metadata = map[string]any{}
		}
		item.SupportingEvidence = append(item.SupportingEvidence, evidence)
	}
	return item, rows.Err()
}

func (s *Store) InvestigationEvidence(ctx context.Context, investigationID string, options storage.ListOptions) (contracts.Page[contracts.InvestigationEvidence], error) {
	limit := normalizedLimit(options.Limit)
	cursorTime, cursorID, err := decodeCursor(options.Cursor)
	if err != nil {
		return contracts.Page[contracts.InvestigationEvidence]{}, err
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM investigations WHERE id=$1)`, investigationID).Scan(&exists); err != nil {
		return contracts.Page[contracts.InvestigationEvidence]{}, err
	}
	if !exists {
		return contracts.Page[contracts.InvestigationEvidence]{}, storage.ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT id,evidence_type,resource_id,summary,confidence,source,metadata,observed_at
		FROM investigation_evidence WHERE investigation_id=$1
		AND ($2::timestamptz IS NULL OR (observed_at,id)<($2,$3))
		ORDER BY observed_at DESC,id DESC LIMIT $4`, investigationID, cursorTime, cursorID, limit+1)
	if err != nil {
		return contracts.Page[contracts.InvestigationEvidence]{}, err
	}
	defer rows.Close()
	page := contracts.Page[contracts.InvestigationEvidence]{Items: []contracts.InvestigationEvidence{}}
	for rows.Next() {
		var evidence contracts.InvestigationEvidence
		var metadata []byte
		if err := rows.Scan(&evidence.ID, &evidence.Type, &evidence.ResourceID, &evidence.Summary, &evidence.Confidence, &evidence.Source, &metadata, &evidence.ObservedAt); err != nil {
			return page, err
		}
		_ = json.Unmarshal(metadata, &evidence.Metadata)
		if evidence.Metadata == nil {
			evidence.Metadata = map[string]any{}
		}
		page.Items = append(page.Items, evidence)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) > limit {
		last := page.Items[limit-1]
		page.NextCursor = encodeCursor(last.ObservedAt, last.ID)
		page.Items = page.Items[:limit]
	}
	return page, nil
}

func (s *Store) UpdateInvestigation(ctx context.Context, investigationID, status, actor, reason string) (contracts.Investigation, error) {
	if status != "open" && status != "acknowledged" && status != "resolved" {
		return contracts.Investigation{}, errors.New("unsupported investigation status")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return contracts.Investigation{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, `UPDATE investigations SET status=$2,updated_at=now() WHERE id=$1`, investigationID, status)
	if err != nil {
		return contracts.Investigation{}, err
	}
	if command.RowsAffected() == 0 {
		return contracts.Investigation{}, storage.ErrNotFound
	}
	if strings.TrimSpace(actor) == "" {
		actor = "operator"
	}
	details, _ := json.Marshal(map[string]any{"status": status, "reason": boundedString(reason, 1024)})
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details) VALUES($1,$2,'investigation.status.changed','investigation',$3,$4)`, ids.New(), actor, investigationID, details); err != nil {
		return contracts.Investigation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return contracts.Investigation{}, err
	}
	return s.GetInvestigation(ctx, investigationID)
}

func (s *Store) ListSuppressions(ctx context.Context, options storage.ListOptions) (contracts.Page[contracts.Suppression], error) {
	if err := s.refreshInvestigationSuppressions(ctx); err != nil {
		return contracts.Page[contracts.Suppression]{}, err
	}
	limit := normalizedLimit(options.Limit)
	cursorEnabled, cursorTime, cursorID, err := decodeSuppressionCursor(options.Cursor)
	if err != nil {
		return contracts.Page[contracts.Suppression]{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id,scope,match_value,reason,actor,created_at,expires_at,enabled,last_matched_at,match_count FROM suppressions
		WHERE ($1::boolean IS NULL OR (enabled,created_at,id)<($1,$2,$3))
		ORDER BY enabled DESC,created_at DESC,id DESC LIMIT $4`, cursorEnabled, cursorTime, cursorID, limit+1)
	if err != nil {
		return contracts.Page[contracts.Suppression]{}, err
	}
	defer rows.Close()
	page := contracts.Page[contracts.Suppression]{Items: []contracts.Suppression{}}
	for rows.Next() {
		var item contracts.Suppression
		if err := rows.Scan(&item.ID, &item.Scope, &item.MatchValue, &item.Reason, &item.Actor, &item.CreatedAt, &item.ExpiresAt, &item.Enabled, &item.LastMatchedAt, &item.MatchCount); err != nil {
			return page, err
		}
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) > limit {
		last := page.Items[limit-1]
		page.NextCursor = encodeSuppressionCursor(last.Enabled, last.CreatedAt, last.ID)
		page.Items = page.Items[:limit]
	}
	return page, nil
}

func (s *Store) CreateSuppression(ctx context.Context, item contracts.Suppression) (contracts.Suppression, error) {
	policyTime := s.currentTime()
	ctx = withPolicyTime(ctx, policyTime)
	allowed := map[string]bool{"investigation": true, "rule": true, "asset": true, "destination-ip": true, "registrable-domain": true, "asn": true, "ja4": true, "asset-rule": true, "asset-destination": true}
	if !allowed[item.Scope] || strings.TrimSpace(item.MatchValue) == "" || strings.TrimSpace(item.Reason) == "" {
		return item, fmt.Errorf("%w: suppression scope, match_value, and reason are required", storage.ErrInvalidInput)
	}
	if len(item.MatchValue) > maximumSuppressionMatchValueBytes || len(item.Reason) > 2048 {
		return item, fmt.Errorf("%w: suppression value or reason exceeds bounds", storage.ErrInvalidInput)
	}
	if (item.Scope == "asset-rule" || item.Scope == "asset-destination") && !validCompoundSuppressionMatch(item.MatchValue) {
		return item, fmt.Errorf("%w: %s suppression requires exactly one nonblank asset|value pair", storage.ErrInvalidInput, item.Scope)
	}
	if item.ID == "" {
		item.ID = ids.New()
	}
	if item.Actor == "" {
		item.Actor = "operator"
	}
	item.CreatedAt = policyTime
	item.Enabled = true
	if item.ExpiresAt != nil && !item.ExpiresAt.After(item.CreatedAt) {
		return item, fmt.Errorf("%w: suppression expiration must be in the future", storage.ErrInvalidInput)
	}
	if item.ExpiresAt == nil && !map[string]bool{"investigation": true, "asset-rule": true, "asset-destination": true}[item.Scope] && !item.ConfirmedPermanent {
		return item, fmt.Errorf("%w: broad permanent suppression requires explicit confirmation", storage.ErrInvalidInput)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if item.Scope == "investigation" {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM investigations WHERE id=$1 OR correlation_key=$1)`, item.MatchValue).Scan(&exists); err != nil {
			return item, err
		}
		if !exists {
			return item, storage.ErrNotFound
		}
	}
	if err := lockSuppressionRecompute(ctx, tx); err != nil {
		return item, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO suppressions(id,scope,match_value,reason,actor,created_at,expires_at,enabled) VALUES($1,$2,$3,$4,$5,$6,$7,true)`, item.ID, item.Scope, item.MatchValue, item.Reason, item.Actor, item.CreatedAt, item.ExpiresAt)
	if err != nil {
		return item, err
	}
	if err := recomputeInvestigationsForSuppressionChangesTx(ctx, tx, []suppressionChange{{scope: item.Scope, matchValue: item.MatchValue}}); err != nil {
		return item, err
	}
	details, _ := json.Marshal(map[string]any{"scope": item.Scope, "match_value": item.MatchValue, "expires_at": item.ExpiresAt})
	if _, err = tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details) VALUES($1,$2,'suppression.created','suppression',$3,$4)`, ids.New(), item.Actor, item.ID, details); err != nil {
		return item, err
	}
	if err = tx.Commit(ctx); err != nil {
		return item, err
	}
	return item, nil
}

func validCompoundSuppressionMatch(value string) bool {
	if strings.Count(value, "|") != 1 {
		return false
	}
	assetID, scopedValue, _ := strings.Cut(value, "|")
	return assetID != "" && scopedValue != "" &&
		assetID == strings.TrimSpace(assetID) && scopedValue == strings.TrimSpace(scopedValue)
}

func (s *Store) DeleteSuppression(ctx context.Context, suppressionID, actor string) error {
	ctx = withPolicyTime(ctx, s.currentTime())
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockSuppressionRecompute(ctx, tx); err != nil {
		return err
	}
	var change suppressionChange
	err = tx.QueryRow(ctx, `UPDATE suppressions SET enabled=false WHERE id=$1 AND enabled RETURNING scope,match_value`, suppressionID).Scan(&change.scope, &change.matchValue)
	if errors.Is(err, pgx.ErrNoRows) {
		return storage.ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := recomputeInvestigationsForSuppressionChangesTx(ctx, tx, []suppressionChange{change}); err != nil {
		return err
	}
	if actor == "" {
		actor = "operator"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id) VALUES($1,$2,'suppression.disabled','suppression',$3)`, ids.New(), actor, suppressionID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) refreshInvestigationSuppressions(ctx context.Context) error {
	policyTime := s.currentTime()
	ctx = withPolicyTime(ctx, policyTime)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := refreshInvestigationSuppressionsTx(ctx, tx, policyTime); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func refreshInvestigationSuppressionsTx(ctx context.Context, tx pgx.Tx, policyTime time.Time) error {
	var expired bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM suppressions WHERE enabled AND expires_at IS NOT NULL AND expires_at<=$1
	)`, policyTime).Scan(&expired); err != nil {
		return fmt.Errorf("inspect expired suppressions: %w", err)
	}
	if !expired {
		return nil
	}
	if err := lockSuppressionRecompute(ctx, tx); err != nil {
		return err
	}
	for {
		rows, err := tx.Query(ctx, `WITH expired AS (
				SELECT id FROM suppressions
				WHERE enabled AND expires_at IS NOT NULL AND expires_at<=$1
				ORDER BY expires_at,id LIMIT $2 FOR UPDATE
			)
			UPDATE suppressions AS suppression SET enabled=false
			FROM expired WHERE suppression.id=expired.id
			RETURNING suppression.scope,suppression.match_value`, policyTime, suppressionChangeBatchSize)
		if err != nil {
			return fmt.Errorf("expire suppressions: %w", err)
		}
		changesByIdentity := map[suppressionChange]struct{}{}
		expiredCount := 0
		for rows.Next() {
			var change suppressionChange
			if err := rows.Scan(&change.scope, &change.matchValue); err != nil {
				rows.Close()
				return fmt.Errorf("scan expired suppression: %w", err)
			}
			expiredCount++
			changesByIdentity[change] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("expire suppressions: %w", err)
		}
		rows.Close()
		if expiredCount == 0 {
			return nil
		}
		changes := make([]suppressionChange, 0, len(changesByIdentity))
		for change := range changesByIdentity {
			changes = append(changes, change)
		}
		if err := recomputeInvestigationsForSuppressionChangesTx(ctx, tx, changes); err != nil {
			return err
		}
		if expiredCount < suppressionChangeBatchSize {
			return nil
		}
	}
}

type suppressionChange struct {
	scope      string
	matchValue string
}

func recomputeInvestigationsForSuppressionChangesTx(ctx context.Context, tx pgx.Tx, changes []suppressionChange) error {
	if len(changes) == 0 {
		return nil
	}
	if len(changes) > suppressionChangeBatchSize {
		return fmt.Errorf("suppression change batch exceeds %d identities", suppressionChangeBatchSize)
	}
	if err := lockSuppressionRecompute(ctx, tx); err != nil {
		return err
	}
	unique := map[suppressionChange]struct{}{}
	for _, change := range changes {
		if !isSuppressionScope(change.scope) || change.matchValue == "" {
			return fmt.Errorf("unsupported suppression change %q=%q", change.scope, change.matchValue)
		}
		unique[change] = struct{}{}
	}
	ordered := make([]suppressionChange, 0, len(unique))
	for change := range unique {
		ordered = append(ordered, change)
	}
	sort.Slice(ordered, func(left, right int) bool {
		if ordered[left].scope == ordered[right].scope {
			return ordered[left].matchValue < ordered[right].matchValue
		}
		return ordered[left].scope < ordered[right].scope
	})
	directValues := make([]string, 0, len(ordered))
	for _, change := range ordered {
		if change.scope == "investigation" {
			directValues = append(directValues, change.matchValue)
		}
	}
	if err := recomputeDirectInvestigationSuppressionChanges(ctx, tx, directValues); err != nil {
		return err
	}
	for _, change := range ordered {
		if change.scope == "investigation" {
			continue
		}
		if err := recomputeEvidenceSuppressionChange(ctx, tx, change); err != nil {
			return err
		}
	}
	return nil
}

func isSuppressionScope(scope string) bool {
	switch scope {
	case "investigation", "rule", "asset", "destination-ip", "registrable-domain", "asn", "ja4", "asset-rule", "asset-destination":
		return true
	default:
		return false
	}
}

func recomputeDirectInvestigationSuppressionChanges(ctx context.Context, tx pgx.Tx, values []string) error {
	if len(values) == 0 {
		return nil
	}
	lastID := ""
	for {
		rows, err := tx.Query(ctx, `SELECT id FROM investigations
			WHERE id>$1 AND (id=ANY($2::text[]) OR correlation_key=ANY($2::text[]))
			ORDER BY id LIMIT $3`, lastID, values, suppressionCandidateBatchSize)
		if err != nil {
			return fmt.Errorf("load investigations affected by direct suppression: %w", err)
		}
		ids, err := scanSuppressionAffectedInvestigationIDs(rows, "investigation")
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		if err := recomputeInvestigationScoresBatched(ctx, tx, ids, nil); err != nil {
			return err
		}
		if len(ids) < suppressionCandidateBatchSize {
			return nil
		}
		lastID = ids[len(ids)-1]
	}
}

func recomputeEvidenceSuppressionChange(ctx context.Context, tx pgx.Tx, change suppressionChange) error {
	lastID := ""
	for {
		ids, err := loadSuppressionAffectedInvestigationBatch(ctx, tx, change, lastID, suppressionCandidateBatchSize)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		if err := recomputeInvestigationScoresBatched(ctx, tx, ids, &change); err != nil {
			return err
		}
		if len(ids) < suppressionCandidateBatchSize {
			return nil
		}
		lastID = ids[len(ids)-1]
	}
}

func loadSuppressionAffectedInvestigationBatch(ctx context.Context, tx pgx.Tx, change suppressionChange, lastID string, limit int) ([]string, error) {
	query, arguments, ok := suppressionAffectedInvestigationQuery(change, lastID, limit)
	if !ok {
		return nil, nil
	}
	rows, err := tx.Query(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("load investigations affected by %s suppression: %w", change.scope, err)
	}
	return scanSuppressionAffectedInvestigationIDs(rows, change.scope)
}

func suppressionAffectedInvestigationQuery(change suppressionChange, lastID string, limit int) (string, []any, bool) {
	const prefix = `SELECT DISTINCT e.investigation_id
		FROM detections d JOIN investigation_evidence e ON e.detection_id=d.id
		WHERE e.investigation_id>$2 AND `
	const suffix = ` ORDER BY e.investigation_id LIMIT $3`
	arguments := []any{change.matchValue, lastID, limit}
	var predicate string
	switch change.scope {
	case "rule":
		predicate = `left(d.rule_id,1024)=$1 AND d.rule_id=$1`
	case "asset":
		predicate = `COALESCE(d.asset_id,'')=$1`
	case "destination-ip":
		predicate = `(CASE
			WHEN jsonb_typeof(d.metadata->'destination_ip')='string' AND overwatch_trim_space(d.metadata->>'destination_ip')<>'' THEN CASE WHEN octet_length(d.metadata->>'destination_ip')<=1024 THEN d.metadata->>'destination_ip' ELSE '' END
			WHEN jsonb_typeof(d.metadata->'destination_domain')='string' AND overwatch_trim_space(d.metadata->>'destination_domain')<>'' THEN CASE WHEN octet_length(left(d.metadata->>'destination_domain',512))<=1024 THEN left(d.metadata->>'destination_domain',512) ELSE '' END
			WHEN jsonb_typeof(d.metadata->'registrable_domain')='string' AND overwatch_trim_space(d.metadata->>'registrable_domain')<>'' THEN CASE WHEN octet_length(left(d.metadata->>'registrable_domain',512))<=1024 THEN left(d.metadata->>'registrable_domain',512) ELSE '' END
			WHEN jsonb_typeof(d.metadata->'subject')='string' AND overwatch_trim_space(d.metadata->>'subject')<>'' THEN CASE WHEN octet_length(left(d.metadata->>'subject',512))<=1024 THEN left(d.metadata->>'subject',512) ELSE '' END
			ELSE '' END)=$1`
	case "registrable-domain":
		predicate = `(CASE
			WHEN jsonb_typeof(d.metadata->'registrable_domain')='string' AND overwatch_trim_space(d.metadata->>'registrable_domain')<>'' THEN CASE WHEN octet_length(d.metadata->>'registrable_domain')<=1024 THEN d.metadata->>'registrable_domain' ELSE '' END
			WHEN jsonb_typeof(d.metadata->'destination_domain')='string' AND overwatch_trim_space(d.metadata->>'destination_domain')<>'' THEN CASE WHEN octet_length(d.metadata->>'destination_domain')<=1024 THEN d.metadata->>'destination_domain' ELSE '' END
			ELSE '' END)=$1`
	case "asn":
		predicate = `left(COALESCE(d.metadata->>'destination_asn',''),1024)=$1 AND d.metadata->>'destination_asn'=$1`
	case "ja4":
		predicate = `(CASE WHEN jsonb_typeof(d.metadata->'ja4')='string' AND octet_length(d.metadata->>'ja4')<=1024 THEN d.metadata->>'ja4' ELSE '' END)=$1`
	case "asset-rule":
		assetID, ruleID, found := strings.Cut(change.matchValue, "|")
		if !found || ruleID == "" {
			return "", nil, false
		}
		predicate = `$1::text<>'' AND COALESCE(d.asset_id,'')=$4 AND left(d.rule_id,1024)=$5 AND d.rule_id=$5`
		arguments = append(arguments, assetID, ruleID)
	case "asset-destination":
		assetID, destination, found := strings.Cut(change.matchValue, "|")
		if !found || assetID == "" || destination == "" {
			return "", nil, false
		}
		predicate = `overwatch_suppression_asset_destination_candidates(d.asset_id,d.metadata) @> ARRAY[$1::text]`
	default:
		return "", nil, false
	}
	return prefix + predicate + suffix, arguments, true
}

func scanSuppressionAffectedInvestigationIDs(rows pgx.Rows, scope string) ([]string, error) {
	defer rows.Close()
	ids := make([]string, 0, suppressionCandidateBatchSize)
	for rows.Next() {
		var investigationID string
		if err := rows.Scan(&investigationID); err != nil {
			return nil, fmt.Errorf("scan %s suppression-affected investigation: %w", scope, err)
		}
		ids = append(ids, investigationID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load investigations affected by %s suppression: %w", scope, err)
	}
	return ids, nil
}

type suppressionIndex map[suppressionChange]struct{}

func loadMatchingSuppressionIndex(ctx context.Context, tx pgx.Tx, at time.Time, inputs map[string]*investigationScoreInput) (suppressionIndex, error) {
	candidates := map[suppressionChange]struct{}{}
	addCandidates := func(items []suppressionCandidate) {
		for _, scoped := range items {
			for _, value := range scoped.candidates {
				if value == "" || value == "<nil>" || value == "0" || len(value) > maximumSuppressionMatchValueBytes {
					continue
				}
				candidates[suppressionChange{scope: scoped.scope, matchValue: value}] = struct{}{}
			}
		}
	}
	for investigationID, input := range inputs {
		addCandidates([]suppressionCandidate{{scope: "investigation", candidates: []string{investigationID, input.correlationKey}}})
		for _, rule := range input.evidenceRules {
			destination := boundedString(firstNonEmpty(mapString(rule.metadata, "destination_domain"), mapString(rule.metadata, "registrable_domain"), mapString(rule.metadata, "destination_ip"), mapString(rule.metadata, "subject")), 512)
			addCandidates(evidenceSuppressionCandidates(rule.ruleID, rule.assetID, destination, rule.metadata))
		}
	}
	if len(candidates) == 0 {
		return suppressionIndex{}, nil
	}
	ordered := make([]suppressionChange, 0, len(candidates))
	for candidate := range candidates {
		ordered = append(ordered, candidate)
	}
	sort.Slice(ordered, func(left, right int) bool {
		if ordered[left].scope == ordered[right].scope {
			return ordered[left].matchValue < ordered[right].matchValue
		}
		return ordered[left].scope < ordered[right].scope
	})
	scopes := make([]string, len(ordered))
	values := make([]string, len(ordered))
	for index, candidate := range ordered {
		scopes[index] = candidate.scope
		values[index] = candidate.matchValue
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT s.scope,s.match_value
		FROM suppressions s JOIN unnest($2::text[],$3::text[]) AS candidate(scope,match_value)
			ON candidate.scope=s.scope AND candidate.match_value=s.match_value
		WHERE s.enabled AND (s.expires_at IS NULL OR s.expires_at>$1)
		ORDER BY s.scope,s.match_value`, at, scopes, values)
	if err != nil {
		return nil, fmt.Errorf("load matching suppressions: %w", err)
	}
	defer rows.Close()
	active := suppressionIndex{}
	for rows.Next() {
		var item suppressionChange
		if err := rows.Scan(&item.scope, &item.matchValue); err != nil {
			return nil, fmt.Errorf("scan matching suppression: %w", err)
		}
		active[item] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load matching suppressions: %w", err)
	}
	return active, nil
}

func (active suppressionIndex) matches(candidates []suppressionCandidate) (bool, error) {
	for _, scoped := range candidates {
		for _, value := range scoped.candidates {
			if value == "" || value == "<nil>" || value == "0" {
				continue
			}
			if _, ok := active[suppressionChange{scope: scoped.scope, matchValue: value}]; ok {
				return true, nil
			}
		}
	}
	return false, nil
}

type investigationScoreInput struct {
	correlationKey string
	evidenceRules  []scoredRule
	overflow       bool
}

type investigationScoreResult struct {
	id         string
	score      int
	breakdown  []byte
	suppressed bool
}

func recomputeInvestigationScoresBatched(ctx context.Context, tx pgx.Tx, ids []string, change *suppressionChange) error {
	for start := 0; start < len(ids); start += suppressionScoreBatchSize {
		end := min(start+suppressionScoreBatchSize, len(ids))
		batchIDs := ids[start:end]
		inputs, err := loadInvestigationScoreInputs(ctx, tx, batchIDs)
		if err != nil {
			return err
		}
		active, err := loadMatchingSuppressionIndex(ctx, tx, currentPolicyTime(ctx), inputs)
		if err != nil {
			return err
		}
		results := make([]investigationScoreResult, 0, len(inputs))
		for _, investigationID := range batchIDs {
			input, ok := inputs[investigationID]
			if !ok {
				continue
			}
			if change != nil && !investigationScoreInputMatchesSuppressionChange(investigationID, input, *change) {
				continue
			}
			score, breakdown, suppressed, err := calculateInvestigationScore(investigationID, input.correlationKey, input.evidenceRules, input.overflow, active.matches)
			if err != nil {
				return fmt.Errorf("calculate investigation %s suppression score: %w", investigationID, err)
			}
			results = append(results, investigationScoreResult{id: investigationID, score: score, breakdown: breakdown, suppressed: suppressed})
		}
		if err := persistInvestigationScores(ctx, tx, results); err != nil {
			return err
		}
	}
	return nil
}

func investigationScoreInputMatchesSuppressionChange(investigationID string, input *investigationScoreInput, change suppressionChange) bool {
	if change.scope == "investigation" {
		return change.matchValue == investigationID || change.matchValue == input.correlationKey
	}
	for _, rule := range input.evidenceRules {
		destination := boundedString(firstNonEmpty(mapString(rule.metadata, "destination_domain"), mapString(rule.metadata, "registrable_domain"), mapString(rule.metadata, "destination_ip"), mapString(rule.metadata, "subject")), 512)
		for _, scoped := range evidenceSuppressionCandidates(rule.ruleID, rule.assetID, destination, rule.metadata) {
			if scoped.scope != change.scope {
				continue
			}
			for _, value := range scoped.candidates {
				if value == change.matchValue {
					return true
				}
			}
		}
	}
	return false
}

func loadInvestigationScoreInputs(ctx context.Context, tx pgx.Tx, ids []string) (map[string]*investigationScoreInput, error) {
	rows, err := tx.Query(ctx, `SELECT id,correlation_key FROM investigations WHERE id=ANY($1::text[]) ORDER BY id FOR UPDATE`, ids)
	if err != nil {
		return nil, fmt.Errorf("lock suppression-affected investigations: %w", err)
	}
	inputs := make(map[string]*investigationScoreInput, len(ids))
	for rows.Next() {
		var investigationID, correlationKey string
		if err := rows.Scan(&investigationID, &correlationKey); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan suppression-affected investigation: %w", err)
		}
		inputs[investigationID] = &investigationScoreInput{correlationKey: correlationKey, evidenceRules: []scoredRule{}}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("lock suppression-affected investigations: %w", err)
	}
	rows.Close()

	rows, err = tx.Query(ctx, `WITH distinct_rules AS (
			SELECT DISTINCT ON (
				e.investigation_id,d.rule_id,COALESCE(d.asset_id,''),COALESCE(d.metadata->>'destination_ip',''),
				COALESCE(d.metadata->>'registrable_domain',''),COALESCE(d.metadata->>'destination_domain',''),
				COALESCE(d.metadata->>'destination_asn',''),COALESCE(d.metadata->>'ja4',''),COALESCE(d.metadata->>'subject',''))
				e.investigation_id,d.rule_id,COALESCE(d.asset_id,'') AS asset_id,
				jsonb_strip_nulls(jsonb_build_object(
					'destination_ip',CASE WHEN jsonb_typeof(d.metadata->'destination_ip')='string' THEN left(d.metadata->>'destination_ip',$2+1) ELSE '' END,
					'registrable_domain',CASE WHEN jsonb_typeof(d.metadata->'registrable_domain')='string' THEN left(d.metadata->>'registrable_domain',$2+1) ELSE '' END,
					'destination_domain',CASE WHEN jsonb_typeof(d.metadata->'destination_domain')='string' THEN left(d.metadata->>'destination_domain',$2+1) ELSE '' END,
					'destination_asn',CASE WHEN octet_length(COALESCE(d.metadata->>'destination_asn',''))<=$2 THEN d.metadata->'destination_asn' ELSE NULL END,
					'ja4',CASE WHEN jsonb_typeof(d.metadata->'ja4')='string' AND octet_length(d.metadata->>'ja4')<=$2 THEN d.metadata->>'ja4' ELSE '' END,
					'subject',CASE WHEN jsonb_typeof(d.metadata->'subject')='string' THEN left(d.metadata->>'subject',$2+1) ELSE '' END,
					'destination_novel',d.metadata->'destination_novel',
					'suricata_evidence',d.metadata->'suricata_evidence',
					'process_path',CASE WHEN jsonb_typeof(d.metadata->'process_path')='string' THEN left(d.metadata->>'process_path',256) ELSE '' END,
					'cloud_provider',CASE WHEN jsonb_typeof(d.metadata->'cloud_provider')='string' THEN left(d.metadata->>'cloud_provider',2048) ELSE '' END
				)) AS metadata,
				COALESCE(d.metadata->>'destination_ip','') AS destination_ip,
				COALESCE(d.metadata->>'registrable_domain','') AS registrable_domain,
				COALESCE(d.metadata->>'destination_domain','') AS destination_domain,
				COALESCE(d.metadata->>'destination_asn','') AS destination_asn,
				COALESCE(d.metadata->>'ja4','') AS ja4,
				COALESCE(d.metadata->>'subject','') AS subject
			FROM investigation_evidence e JOIN detections d ON d.id=e.detection_id
			WHERE e.investigation_id=ANY($1::text[]) AND e.detection_id IS NOT NULL
			ORDER BY e.investigation_id,d.rule_id,COALESCE(d.asset_id,''),COALESCE(d.metadata->>'destination_ip',''),
				COALESCE(d.metadata->>'registrable_domain',''),COALESCE(d.metadata->>'destination_domain',''),
				COALESCE(d.metadata->>'destination_asn',''),COALESCE(d.metadata->>'ja4',''),COALESCE(d.metadata->>'subject',''),
				e.observed_at DESC,e.id DESC
		), ranked AS (
			SELECT investigation_id,rule_id,asset_id,metadata,
				row_number() OVER (PARTITION BY investigation_id ORDER BY rule_id,asset_id,destination_ip,registrable_domain,destination_domain,destination_asn,ja4,subject) AS ordinal
			FROM distinct_rules
		)
		SELECT investigation_id,rule_id,asset_id,metadata,ordinal FROM ranked WHERE ordinal<=257 ORDER BY investigation_id,ordinal`, ids, maximumSuppressionMatchValueBytes)
	if err != nil {
		return nil, fmt.Errorf("load batched investigation score evidence: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var investigationID, ruleID, assetID string
		var encoded []byte
		var ordinal int
		if err := rows.Scan(&investigationID, &ruleID, &assetID, &encoded, &ordinal); err != nil {
			return nil, fmt.Errorf("scan batched investigation score evidence: %w", err)
		}
		input := inputs[investigationID]
		if input == nil {
			continue
		}
		if ordinal > 256 {
			input.overflow = true
			continue
		}
		metadata := map[string]any{}
		_ = json.Unmarshal(encoded, &metadata)
		input.evidenceRules = append(input.evidenceRules, scoredRule{ruleID: ruleID, assetID: assetID, metadata: metadata})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load batched investigation score evidence: %w", err)
	}
	return inputs, nil
}

func persistInvestigationScores(ctx context.Context, tx pgx.Tx, scores []investigationScoreResult) error {
	if len(scores) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, score := range scores {
		batch.Queue(`UPDATE investigations SET risk_score=$2,score_breakdown=$3,status=CASE WHEN suppressed AND NOT $4 THEN 'open' ELSE status END,suppressed=$4,updated_at=now() WHERE id=$1`, score.id, score.score, score.breakdown, score.suppressed)
	}
	results := tx.SendBatch(ctx, batch)
	for range scores {
		if _, err := results.Exec(); err != nil {
			_ = results.Close()
			return fmt.Errorf("persist batched investigation scores: %w", err)
		}
	}
	if err := results.Close(); err != nil {
		return fmt.Errorf("persist batched investigation scores: %w", err)
	}
	return nil
}

func encodeInvestigationCursor(risk int, observedAt time.Time, id string) string {
	raw := strconv.Itoa(risk) + "|" + observedAt.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeInvestigationCursor(cursor string) (any, any, string, error) {
	if cursor == "" {
		return nil, nil, "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, nil, "", errors.New("invalid investigation cursor")
	}
	parts := strings.SplitN(string(decoded), "|", 3)
	if len(parts) != 3 || parts[2] == "" {
		return nil, nil, "", errors.New("invalid investigation cursor")
	}
	risk, err := strconv.Atoi(parts[0])
	if err != nil || risk < 0 || risk > 100 {
		return nil, nil, "", errors.New("invalid investigation cursor")
	}
	observedAt, err := time.Parse(time.RFC3339Nano, parts[1])
	if err != nil {
		return nil, nil, "", errors.New("invalid investigation cursor")
	}
	return risk, observedAt, parts[2], nil
}

func encodeSuppressionCursor(enabled bool, createdAt time.Time, id string) string {
	raw := strconv.FormatBool(enabled) + "|" + createdAt.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeSuppressionCursor(cursor string) (any, any, string, error) {
	if cursor == "" {
		return nil, nil, "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, nil, "", errors.New("invalid suppression cursor")
	}
	parts := strings.SplitN(string(decoded), "|", 3)
	if len(parts) != 3 || parts[2] == "" {
		return nil, nil, "", errors.New("invalid suppression cursor")
	}
	enabled, err := strconv.ParseBool(parts[0])
	if err != nil {
		return nil, nil, "", errors.New("invalid suppression cursor")
	}
	createdAt, err := time.Parse(time.RFC3339Nano, parts[1])
	if err != nil {
		return nil, nil, "", errors.New("invalid suppression cursor")
	}
	return enabled, createdAt, parts[2], nil
}

func (s *Store) ListDatasets(ctx context.Context) ([]contracts.DatasetState, error) {
	rows, err := sqlcgen.New(s.pool).ListEnrichmentDatasets(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]contracts.DatasetState, 0, len(rows))
	now := time.Now()
	for _, row := range rows {
		item := contracts.DatasetState{Name: row.Name, Type: row.DatasetType, Source: row.Source, LocalPath: row.LocalPath, Format: row.Format, Version: row.Version, Checksum: row.Checksum, DownloadedAt: optionalSQLCTime(row.DownloadedAt), ImportedAt: optionalSQLCTime(row.ImportedAt), LastValidatedAt: optionalSQLCTime(row.LastValidatedAt), LastUpdateAttempt: optionalSQLCTime(row.LastUpdateAttempt), LastError: row.LastError, ExpiresAt: optionalSQLCTime(row.ExpiresAt), RecordCount: row.RecordCount, Valid: row.Valid}
		item.Stale = item.ExpiresAt != nil && item.ExpiresAt.Before(now)
		items = append(items, item)
	}
	return items, nil
}

func optionalSQLCTime(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	stamp := value.Time
	return &stamp
}

func (s *Store) UpsertDataset(ctx context.Context, item contracts.DatasetState) error {
	if item.Name == "" || item.Type == "" || item.Source == "" || item.LocalPath == "" || item.Format == "" {
		return errors.New("dataset identity fields are required")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO enrichment_datasets(name,dataset_type,source,local_path,format,version,checksum,downloaded_at,imported_at,last_validated_at,last_update_attempt,last_error,expires_at,record_count,valid)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT(name) DO UPDATE SET dataset_type=EXCLUDED.dataset_type,source=EXCLUDED.source,local_path=EXCLUDED.local_path,format=EXCLUDED.format,version=EXCLUDED.version,checksum=EXCLUDED.checksum,downloaded_at=EXCLUDED.downloaded_at,imported_at=EXCLUDED.imported_at,last_validated_at=EXCLUDED.last_validated_at,last_update_attempt=EXCLUDED.last_update_attempt,last_error=EXCLUDED.last_error,expires_at=EXCLUDED.expires_at,record_count=EXCLUDED.record_count,valid=EXCLUDED.valid,updated_at=now()`, item.Name, item.Type, item.Source, item.LocalPath, item.Format, item.Version, item.Checksum, item.DownloadedAt, item.ImportedAt, item.LastValidatedAt, item.LastUpdateAttempt, item.LastError, item.ExpiresAt, item.RecordCount, item.Valid)
	return err
}

func (s *Store) ScanDiff(ctx context.Context, scanID string) (contracts.ScanDiff, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scan_runs WHERE id=$1)`, scanID).Scan(&exists); err != nil {
		return contracts.ScanDiff{}, err
	}
	if !exists {
		return contracts.ScanDiff{}, storage.ErrNotFound
	}
	result := contracts.ScanDiff{ScanID: scanID, Items: []contracts.ScanDifference{}}
	rows, err := s.pool.Query(ctx, `SELECT id,COALESCE(previous_scan_id,''),difference_type,COALESCE(host(address),''),COALESCE(asset_id,''),summary,before_state,after_state,observed_at FROM scan_differences WHERE scan_id=$1 ORDER BY observed_at DESC,difference_type,id`, scanID)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var item contracts.ScanDifference
		var before, after []byte
		var previous string
		if err := rows.Scan(&item.ID, &previous, &item.Type, &item.Address, &item.AssetID, &item.Summary, &before, &after, &item.ObservedAt); err != nil {
			return result, err
		}
		if result.PreviousScanID == "" {
			result.PreviousScanID = previous
		}
		_ = json.Unmarshal(before, &item.Before)
		_ = json.Unmarshal(after, &item.After)
		if item.Before == nil {
			item.Before = map[string]any{}
		}
		if item.After == nil {
			item.After = map[string]any{}
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}

func (s *Store) PrivacySummary(ctx context.Context) (contracts.PrivacySummary, error) {
	result := contracts.PrivacySummary{GeneratedAt: time.Now().UTC(), Providers: []contracts.PrivacyProvider{}, ByAsset: []contracts.PrivacyAsset{}, Trends: []contracts.PrivacyTrend{}}
	flows, err := s.ListFlows(ctx, storage.ListOptions{Limit: 200})
	if err != nil {
		return result, err
	}
	type providerKey struct {
		provider, category, basis string
		confidence                float64
	}
	providerCounts := map[providerKey]*contracts.PrivacyProvider{}
	assetCounts := map[string]*contracts.PrivacyAsset{}
	trendCounts := map[string]*contracts.PrivacyTrend{}
	for _, flow := range flows.Items {
		bytes := flow.BytesForward + flow.BytesReverse
		for _, classification := range flow.Intelligence {
			if classification.Category != "advertising" && classification.Category != "analytics" && classification.Category != "attribution" && classification.Category != "messaging" {
				continue
			}
			provider := firstNonEmpty(classification.Provider, classification.Service)
			key := providerKey{provider, classification.Category, classification.Basis, classification.Confidence}
			if providerCounts[key] == nil {
				providerCounts[key] = &contracts.PrivacyProvider{Provider: provider, Category: classification.Category, Confidence: classification.Confidence, Basis: classification.Basis}
			}
			providerCounts[key].Flows++
			providerCounts[key].Bytes += bytes
			assetID, assetName := flow.Initiator.AssetID, flow.Initiator.Name
			if assetID != "" {
				if assetCounts[assetID] == nil {
					assetCounts[assetID] = &contracts.PrivacyAsset{AssetID: assetID, AssetName: assetName}
				}
				assetCounts[assetID].Flows++
				assetCounts[assetID].Bytes += bytes
			}
			day := flow.LastSeen.UTC().Truncate(24 * time.Hour)
			trendKey := day.Format(time.RFC3339) + "|" + classification.Category
			if trendCounts[trendKey] == nil {
				trendCounts[trendKey] = &contracts.PrivacyTrend{Timestamp: day, Category: classification.Category}
			}
			trendCounts[trendKey].Flows++
			trendCounts[trendKey].Bytes += bytes
		}
	}
	for _, item := range providerCounts {
		result.Providers = append(result.Providers, *item)
	}
	for _, item := range assetCounts {
		result.ByAsset = append(result.ByAsset, *item)
	}
	for _, item := range trendCounts {
		result.Trends = append(result.Trends, *item)
	}
	sort.Slice(result.Providers, func(i, j int) bool { return result.Providers[i].Bytes > result.Providers[j].Bytes })
	sort.Slice(result.ByAsset, func(i, j int) bool { return result.ByAsset[i].Bytes > result.ByAsset[j].Bytes })
	sort.Slice(result.Trends, func(i, j int) bool { return result.Trends[i].Timestamp.Before(result.Trends[j].Timestamp) })
	return result, nil
}

func (s *Store) OperatorCredential(ctx context.Context) (string, string, bool, error) {
	var hash, actor string
	err := s.pool.QueryRow(ctx, `SELECT password_hash,actor FROM operator_credentials WHERE id='operator'`).Scan(&hash, &actor)
	if err == pgx.ErrNoRows {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return hash, actor, true, nil
}

func (s *Store) SetOperatorCredential(ctx context.Context, hash, actor string) error {
	if !strings.HasPrefix(hash, "$argon2id$") {
		return errors.New("operator password must be Argon2id encoded")
	}
	if actor == "" {
		actor = "operator"
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO operator_credentials(id,actor,password_hash) VALUES('operator',$1,$2) ON CONFLICT(id) DO UPDATE SET actor=EXCLUDED.actor,password_hash=EXCLUDED.password_hash,password_changed_at=now()`, actor, hash); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE operator_sessions SET revoked_at=now() WHERE revoked_at IS NULL`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id) VALUES($1,$2,'auth.password.changed','operator','operator')`, ids.New(), actor); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) CreateOperatorSession(ctx context.Context, session storage.OperatorSession, maximum int) error {
	if maximum < 1 {
		maximum = 1
	}
	if maximum > 64 {
		maximum = 64
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('overwatch:operator-sessions'))`); err != nil {
		return fmt.Errorf("serialize operator session creation: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM operator_sessions WHERE expires_at<=now() OR revoked_at IS NOT NULL`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operator_sessions(id,token_hash,csrf_hash,actor,created_at,expires_at,last_used_at,user_agent_hash) VALUES($1,$2,$3,$4,$5,$6,$5,$7)`, session.ID, session.TokenHash, session.CSRFHash, session.Actor, session.CreatedAt, session.ExpiresAt, session.UserAgentHash); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details) VALUES($1,$2,'auth.login.succeeded','operator','operator',jsonb_build_object('session_id',$3::text))`, ids.New(), session.Actor, session.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM operator_sessions WHERE id IN (SELECT id FROM operator_sessions WHERE revoked_at IS NULL ORDER BY created_at DESC OFFSET $1)`, maximum); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) OperatorSession(ctx context.Context, tokenHash string) (storage.OperatorSession, error) {
	var session storage.OperatorSession
	err := s.pool.QueryRow(ctx, `SELECT id,token_hash,csrf_hash,actor,created_at,expires_at,last_used_at,revoked_at,user_agent_hash FROM operator_sessions WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>now()`, tokenHash).Scan(&session.ID, &session.TokenHash, &session.CSRFHash, &session.Actor, &session.CreatedAt, &session.ExpiresAt, &session.LastUsedAt, &session.RevokedAt, &session.UserAgentHash)
	if err == pgx.ErrNoRows {
		return session, storage.ErrNotFound
	}
	return session, err
}

func (s *Store) TouchOperatorSession(ctx context.Context, sessionID string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE operator_sessions SET last_used_at=$2 WHERE id=$1 AND last_used_at<$2::timestamptz-interval '1 minute'`, sessionID, at)
	return err
}
func (s *Store) RevokeOperatorSession(ctx context.Context, sessionID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var actor string
	if err := tx.QueryRow(ctx, `UPDATE operator_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL RETURNING actor`, sessionID).Scan(&actor); err == pgx.ErrNoRows {
		return storage.ErrNotFound
	} else if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details) VALUES($1,$2,'auth.logout','operator','operator',jsonb_build_object('session_id',$3::text))`, ids.New(), actor, sessionID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) RevokeAllOperatorSessions(ctx context.Context, actor string) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, `UPDATE operator_sessions SET revoked_at=now() WHERE revoked_at IS NULL`)
	if err != nil {
		return 0, err
	}
	if actor == "" {
		actor = "operator"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details) VALUES($1,$2,'auth.sessions.revoked','operator','operator',jsonb_build_object('count',$3::bigint))`, ids.New(), actor, command.RowsAffected()); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return command.RowsAffected(), nil
}
func (s *Store) OperatorAuthStatus(ctx context.Context) (bool, int, error) {
	var initialized bool
	var sessions int
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM operator_credentials WHERE id='operator'),(SELECT count(*) FROM operator_sessions WHERE revoked_at IS NULL AND expires_at>now())`).Scan(&initialized, &sessions)
	return initialized, sessions, err
}

func (s *Store) RecordAudit(ctx context.Context, actor, action, resourceType, resourceID string, details map[string]any) error {
	if actor == "" {
		actor = "unknown"
	}
	if details == nil {
		details = map[string]any{}
	}
	encoded, err := json.Marshal(boundedEvidenceMetadata(details))
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details) VALUES($1,$2,$3,$4,$5,$6)`, ids.New(), boundedString(actor, 128), boundedString(action, 128), boundedString(resourceType, 128), nullString(boundedString(resourceID, 192)), encoded)
	return err
}
