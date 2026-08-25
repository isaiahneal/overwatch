package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/jackc/pgx/v5"
)

type RetentionResult struct {
	JobID         string               `json:"job_id,omitempty"`
	DryRun        bool                 `json:"dry_run"`
	Cutoffs       map[string]time.Time `json:"cutoffs"`
	DeletedCounts map[string]int64     `json:"deleted_counts"`
}

func (s *Store) RunRetention(ctx context.Context, policy config.Retention, now time.Time, dryRun bool) (RetentionResult, error) {
	now = now.UTC()
	result := RetentionResult{DryRun: dryRun, Cutoffs: map[string]time.Time{"observations": now.AddDate(0, 0, -policy.ObservationsDays), "flows": now.AddDate(0, 0, -policy.FlowsDays), "audit": now.AddDate(0, 0, -policy.AuditDays)}, DeletedCounts: map[string]int64{}}
	tables := []struct {
		name   string
		column string
		cutoff time.Time
	}{
		{"observations", "observed_at", result.Cutoffs["observations"]},
		{"domain_resolutions", "last_seen", result.Cutoffs["observations"]},
		{"flows", "last_seen", result.Cutoffs["flows"]},
		{"ja4_observations", "last_seen", result.Cutoffs["observations"]},
		{"advertising_identifier_sightings", "last_seen", result.Cutoffs["observations"]},
		{"operator_sessions", "expires_at", now},
		{"audit_events", "occurred_at", result.Cutoffs["audit"]},
		{"ingestion_failures", "quarantined_at", result.Cutoffs["observations"]},
	}
	if dryRun {
		for _, table := range tables {
			query := fmt.Sprintf("SELECT count(*) FROM %s WHERE %s < $1", table.name, table.column)
			var count int64
			if err := s.pool.QueryRow(ctx, query, table.cutoff).Scan(&count); err != nil {
				return result, fmt.Errorf("preview retention for %s: %w", table.name, err)
			}
			result.DeletedCounts[table.name] = count
		}
		return result, nil
	}
	result.JobID = ids.New()
	if _, err := s.pool.Exec(ctx, `INSERT INTO retention_jobs(id,status,started_at) VALUES($1,'running',$2)`, result.JobID, now); err != nil {
		return result, fmt.Errorf("start retention job: %w", err)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return result, fmt.Errorf("begin retention: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, table := range tables {
		if table.name == "flows" {
			// Search entries are polymorphic and therefore cannot carry a foreign key
			// to flows. Lock the expired flow rows before removing their registry
			// entries so concurrent ingestion cannot leave a dead search route.
			_, cleanupErr := tx.Exec(ctx, `DELETE FROM search_entries AS search
				USING (
					SELECT id
					FROM flows
					WHERE last_seen < $1
					FOR UPDATE
				) AS expired
				WHERE search.resource_type = 'flow'
				  AND search.resource_id = expired.id`, table.cutoff)
			if cleanupErr != nil {
				_, _ = s.pool.Exec(context.WithoutCancel(ctx), `UPDATE retention_jobs SET status='failed',finished_at=now(),error=$2 WHERE id=$1`, result.JobID, cleanupErr.Error())
				return result, fmt.Errorf("retain flow search entries: %w", cleanupErr)
			}
		}
		query := fmt.Sprintf("DELETE FROM %s WHERE %s < $1", table.name, table.column)
		command, deleteErr := tx.Exec(ctx, query, table.cutoff)
		if deleteErr != nil {
			_, _ = s.pool.Exec(context.WithoutCancel(ctx), `UPDATE retention_jobs SET status='failed',finished_at=now(),error=$2 WHERE id=$1`, result.JobID, deleteErr.Error())
			return result, fmt.Errorf("retain %s: %w", table.name, deleteErr)
		}
		result.DeletedCounts[table.name] = command.RowsAffected()
	}
	counts, _ := json.Marshal(result.DeletedCounts)
	if _, err := tx.Exec(ctx, `UPDATE retention_jobs SET status='completed',finished_at=now(),deleted_counts=$2 WHERE id=$1`, result.JobID, counts); err != nil {
		return result, fmt.Errorf("finish retention job: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return result, fmt.Errorf("commit retention: %w", err)
	}
	return result, nil
}
