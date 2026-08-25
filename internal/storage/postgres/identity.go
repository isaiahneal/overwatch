package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/internal/ids"
	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

func (s *Store) MergeAssets(ctx context.Context, sourceID, targetID, actor, reason string) (contracts.IdentityAction, error) {
	if sourceID == "" || targetID == "" || sourceID == targetID || strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" {
		return contracts.IdentityAction{}, fmt.Errorf("%w: merge requires distinct source/target assets, actor, and reason", storage.ErrInvalidInput)
	}
	if len(sourceID) > 192 || len(targetID) > 192 || len(reason) > 1024 {
		return contracts.IdentityAction{}, fmt.Errorf("%w: merge asset IDs or reason exceed bounds", storage.ErrInvalidInput)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("begin identity merge: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var sourceMergedInto, targetMergedInto *string
	if err := tx.QueryRow(ctx, `SELECT merged_into_asset_id FROM assets WHERE id=$1 FOR UPDATE`, sourceID).Scan(&sourceMergedInto); err == pgx.ErrNoRows {
		return contracts.IdentityAction{}, storage.ErrNotFound
	} else if err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("lock source asset: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT merged_into_asset_id FROM assets WHERE id=$1 FOR UPDATE`, targetID).Scan(&targetMergedInto); err == pgx.ErrNoRows {
		return contracts.IdentityAction{}, storage.ErrNotFound
	} else if err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("lock target asset: %w", err)
	}
	if sourceMergedInto != nil || targetMergedInto != nil {
		return contracts.IdentityAction{}, fmt.Errorf("%w: merge source and target must both be unmerged root assets", storage.ErrConflict)
	}
	if _, err := tx.Exec(ctx, `UPDATE assets SET merged_into_asset_id=$2,version=version+1 WHERE id=$1`, sourceID, targetID); err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("merge asset: %w", err)
	}
	action := contracts.IdentityAction{ID: ids.New(), Action: "merge", SourceAssetID: sourceID, TargetAssetID: targetID, Actor: actor, Reason: reason, Reversible: map[string]any{"previous_merged_into_asset_id": nil}, OccurredAt: time.Now().UTC()}
	if err := recordIdentityAction(ctx, tx, action); err != nil {
		return contracts.IdentityAction{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("commit identity merge: %w", err)
	}
	return action, nil
}

func (s *Store) SplitAsset(ctx context.Context, sourceID, actor, reason string) (contracts.IdentityAction, error) {
	if sourceID == "" || strings.TrimSpace(actor) == "" || strings.TrimSpace(reason) == "" {
		return contracts.IdentityAction{}, fmt.Errorf("%w: split requires source asset, actor, and reason", storage.ErrInvalidInput)
	}
	if len(sourceID) > 192 || len(reason) > 1024 {
		return contracts.IdentityAction{}, fmt.Errorf("%w: split asset ID or reason exceeds bounds", storage.ErrInvalidInput)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("begin identity split: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var previousTarget *string
	if err := tx.QueryRow(ctx, `SELECT merged_into_asset_id FROM assets WHERE id=$1 FOR UPDATE`, sourceID).Scan(&previousTarget); err == pgx.ErrNoRows {
		return contracts.IdentityAction{}, storage.ErrNotFound
	} else if err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("lock split asset: %w", err)
	}
	if previousTarget == nil {
		return contracts.IdentityAction{}, fmt.Errorf("%w: asset is not currently merged", storage.ErrConflict)
	}
	if _, err := tx.Exec(ctx, `UPDATE assets SET merged_into_asset_id=NULL,version=version+1 WHERE id=$1`, sourceID); err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("split asset: %w", err)
	}
	action := contracts.IdentityAction{ID: ids.New(), Action: "split", SourceAssetID: sourceID, TargetAssetID: *previousTarget, Actor: actor, Reason: reason, Reversible: map[string]any{"previous_merged_into_asset_id": *previousTarget}, OccurredAt: time.Now().UTC()}
	if err := recordIdentityAction(ctx, tx, action); err != nil {
		return contracts.IdentityAction{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return contracts.IdentityAction{}, fmt.Errorf("commit identity split: %w", err)
	}
	return action, nil
}

func recordIdentityAction(ctx context.Context, tx pgx.Tx, action contracts.IdentityAction) error {
	reversible, _ := json.Marshal(action.Reversible)
	if _, err := tx.Exec(ctx, `INSERT INTO identity_actions(id,action,source_asset_id,target_asset_id,actor,reason,reversible_data,occurred_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, action.ID, action.Action, action.SourceAssetID, nullString(action.TargetAssetID), action.Actor, action.Reason, reversible, action.OccurredAt); err != nil {
		return fmt.Errorf("record identity action: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events(id,actor,action,resource_type,resource_id,details,occurred_at) VALUES($1,$2,$3,'asset',$4,$5,$6)`, ids.New(), action.Actor, "identity."+action.Action, action.SourceAssetID, reversible, action.OccurredAt); err != nil {
		return fmt.Errorf("audit identity action: %w", err)
	}
	return nil
}
