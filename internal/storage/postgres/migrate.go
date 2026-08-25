package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/isaiahneal/overwatch/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type MigrationStatus struct {
	Current int64    `json:"current"`
	Pending []string `json:"pending"`
}

const (
	legacyHomeLabIntelligenceChecksum = "8551e43e1cfb2507570fe2cbeb2a54c5bb1efce8bd4f42932d401f584d537aca"
	legacyOperatorSecurityChecksum    = "75b7261b5bec77c9eb78244f20b0d57fe806b68da9f8c6eecb2a0eddc6c40f52"
	legacyChecksumRepairVersion       = int64(9)
)

type migrationDefinition struct {
	Version  int64
	Name     string
	Checksum string
	Contents []byte
}

type migrationLedgerEntry struct {
	Version  int64
	Name     string
	Checksum string
}

type migrationSchemaQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version bigint PRIMARY KEY, name text NOT NULL, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("create migration ledger: %w", err)
	}
	// Validate the complete ledger before applying anything. Per-migration
	// checksum checks alone cannot detect an unknown future row or a historical
	// gap that would otherwise be filled after later migrations already ran.
	if _, err := Status(ctx, pool); err != nil {
		return fmt.Errorf("validate migration ledger before upgrade: %w", err)
	}
	files, err := migrationFiles()
	if err != nil {
		return err
	}
	for _, name := range files {
		if err := applyMigration(ctx, pool, name); err != nil {
			return err
		}
	}
	return nil
}

func Status(ctx context.Context, pool *pgxpool.Pool) (MigrationStatus, error) {
	var status MigrationStatus
	var initialized bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&initialized); err != nil {
		return status, fmt.Errorf("inspect migration ledger: %w", err)
	}
	definitions, err := migrationDefinitions()
	if err != nil {
		return status, err
	}
	if !initialized {
		for _, definition := range definitions {
			status.Pending = append(status.Pending, definition.Name)
		}
		return status, nil
	}

	rows, err := pool.Query(ctx, `SELECT version,name,checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return status, fmt.Errorf("read migration ledger: %w", err)
	}
	deferredClose := true
	defer func() {
		if deferredClose {
			rows.Close()
		}
	}()
	applied := make(map[int64]migrationLedgerEntry, len(definitions))
	for rows.Next() {
		var entry migrationLedgerEntry
		if err := rows.Scan(&entry.Version, &entry.Name, &entry.Checksum); err != nil {
			return status, fmt.Errorf("scan migration ledger: %w", err)
		}
		applied[entry.Version] = entry
		status.Current = max(status.Current, entry.Version)
	}
	if err := rows.Err(); err != nil {
		return status, fmt.Errorf("read migration ledger: %w", err)
	}
	rows.Close()
	deferredClose = false

	byVersion := make(map[int64]migrationDefinition, len(definitions))
	for _, definition := range definitions {
		if _, exists := byVersion[definition.Version]; exists {
			return status, fmt.Errorf("embedded migrations contain duplicate version %d", definition.Version)
		}
		byVersion[definition.Version] = definition
	}
	for version, entry := range applied {
		definition, exists := byVersion[version]
		if !exists {
			return status, fmt.Errorf("migration ledger contains unknown applied version %d (%s)", version, entry.Name)
		}
		if entry.Name != definition.Name {
			return status, fmt.Errorf("migration %d name drift: ledger=%q embedded=%q", version, entry.Name, definition.Name)
		}
		if entry.Checksum == definition.Checksum {
			continue
		}
		if _, repairApplied := applied[legacyChecksumRepairVersion]; repairApplied {
			return status, fmt.Errorf("migration %d checksum drift remained after migration %d: ledger=%s embedded=%s", version, legacyChecksumRepairVersion, entry.Checksum, definition.Checksum)
		}
		if err := verifyAllowedLegacyMigration(ctx, pool, definition, entry.Checksum); err != nil {
			return status, fmt.Errorf("migration %d checksum drift: ledger=%s embedded=%s: %w", version, entry.Checksum, definition.Checksum, err)
		}
	}
	for _, definition := range definitions {
		if _, exists := applied[definition.Version]; exists {
			continue
		}
		if definition.Version <= status.Current {
			return status, fmt.Errorf("migration ledger is missing version %d (%s) before applied version %d", definition.Version, definition.Name, status.Current)
		}
		status.Pending = append(status.Pending, definition.Name)
	}
	return status, nil
}

func migrationDefinitions() ([]migrationDefinition, error) {
	files, err := migrationFiles()
	if err != nil {
		return nil, err
	}
	definitions := make([]migrationDefinition, 0, len(files))
	for _, name := range files {
		definition, err := loadMigrationDefinition(name)
		if err != nil {
			return nil, err
		}
		definitions = append(definitions, definition)
	}
	return definitions, nil
}

func migrationFiles() ([]string, error) {
	entries, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func migrationVersion(name string) (int64, error) {
	prefix, _, ok := strings.Cut(name, "_")
	if !ok {
		return 0, fmt.Errorf("migration %q has no numeric prefix", name)
	}
	version, err := strconv.ParseInt(prefix, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse migration version %q: %w", name, err)
	}
	return version, nil
}

func applyMigration(ctx context.Context, pool *pgxpool.Pool, name string) error {
	definition, err := loadMigrationDefinition(name)
	if err != nil {
		return err
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin migration %s: %w", name, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1196641614)`); err != nil {
		return fmt.Errorf("lock migrations: %w", err)
	}
	var existingName, existingChecksum string
	err = tx.QueryRow(ctx, `SELECT name,checksum FROM schema_migrations WHERE version=$1`, definition.Version).Scan(&existingName, &existingChecksum)
	if err == nil {
		if existingName != definition.Name {
			return fmt.Errorf("migration %d name drift: ledger=%q embedded=%q", definition.Version, existingName, definition.Name)
		}
		if existingChecksum != definition.Checksum {
			var repairApplied bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)`, legacyChecksumRepairVersion).Scan(&repairApplied); err != nil {
				return fmt.Errorf("inspect migration checksum repair state: %w", err)
			}
			if repairApplied {
				return fmt.Errorf("migration %d checksum drift remained after migration %d: ledger=%s embedded=%s", definition.Version, legacyChecksumRepairVersion, existingChecksum, definition.Checksum)
			}
			if err := verifyAllowedLegacyMigration(ctx, tx, definition, existingChecksum); err != nil {
				return fmt.Errorf("migration %d checksum drift: ledger=%s embedded=%s: %w", definition.Version, existingChecksum, definition.Checksum, err)
			}
		}
		return tx.Commit(ctx)
	}
	if err != pgx.ErrNoRows {
		return fmt.Errorf("check migration %d: %w", definition.Version, err)
	}
	if _, err := tx.Exec(ctx, string(definition.Contents)); err != nil {
		return fmt.Errorf("apply migration %s: %w", name, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)`, definition.Version, definition.Name, definition.Checksum); err != nil {
		return fmt.Errorf("record migration %s: %w", name, err)
	}
	return tx.Commit(ctx)
}

func loadMigrationDefinition(name string) (migrationDefinition, error) {
	version, err := migrationVersion(name)
	if err != nil {
		return migrationDefinition{}, err
	}
	contents, err := migrations.Files.ReadFile(name)
	if err != nil {
		return migrationDefinition{}, fmt.Errorf("read migration %s: %w", name, err)
	}
	sum := sha256.Sum256(contents)
	return migrationDefinition{Version: version, Name: name, Checksum: hex.EncodeToString(sum[:]), Contents: contents}, nil
}

func verifyAllowedLegacyMigration(ctx context.Context, queryer migrationSchemaQuerier, definition migrationDefinition, checksum string) error {
	switch {
	case definition.Version == 6 && definition.Name == "000006_home_lab_intelligence.sql" && checksum == legacyHomeLabIntelligenceChecksum:
		return verifyLegacyHomeLabIntelligenceSchema(ctx, queryer)
	case definition.Version == 7 && definition.Name == "000007_operator_security.sql" && checksum == legacyOperatorSecurityChecksum:
		return verifyLegacyOperatorSecuritySchema(ctx, queryer)
	default:
		return fmt.Errorf("checksum is not an explicitly allowed legacy value")
	}
}

func verifyLegacyHomeLabIntelligenceSchema(ctx context.Context, queryer migrationSchemaQuerier) error {
	relations := []string{
		"suricata_evidence", "ja4_observations", "enrichment_datasets", "flow_enrichments",
		"domain_attribution_evidence", "asset_role_changes", "behavioral_baselines", "investigations",
		"investigation_evidence", "suppressions", "scan_differences", "search_entries",
		"observations_community_time_idx", "flows_community_time_idx",
		"suricata_evidence_signature_time_idx", "suricata_evidence_community_time_idx",
		"ja4_asset_time_idx", "ja4_value_time_idx", "flow_enrichments_asn_idx", "flow_enrichments_cloud_idx",
		"domain_attribution_flow_selected_idx", "domain_attribution_client_ip_time_idx",
		"domain_attribution_shared_domain_time_idx", "domain_attribution_registrable_time_idx",
		"assets_role_last_seen_idx", "asset_role_changes_asset_time_idx", "investigations_status_risk_time_idx",
		"investigations_asset_time_idx", "investigation_evidence_case_time_idx",
		"investigation_evidence_community_idx", "investigation_evidence_ja4_idx",
		"suppressions_active_scope_idx", "suppressions_expiration_idx", "scan_differences_scan_type_idx",
		"search_entries_vector_idx", "search_entries_time_idx",
	}
	columns := []migrationColumnInvariant{
		{relation: "sensors", names: []string{"coverage_mode", "capabilities", "flow_table_entries", "flow_table_capacity", "capacity_flow_flushes", "decode_failures", "event_queue_entries", "event_queue_capacity", "spool_capacity_bytes", "spool_rejected_events", "last_successful_delivery", "capture_ingestion_lag_ms"}},
		{relation: "observations", names: []string{"community_id"}},
		{relation: "flows", names: []string{"community_id", "partial", "capture_complete", "flush_reason"}},
		{relation: "assets", names: []string{"role"}},
		{relation: "detections", names: []string{"metadata"}},
		{relation: "scan_runs", names: []string{"scanner_backend", "scanner_backend_version"}},
		{relation: "suricata_evidence", names: []string{"event_id", "event_type", "community_id", "metadata", "observed_at"}},
		{relation: "ja4_observations", names: []string{"ja4", "asset_id", "sensor_id", "last_seen"}},
		{relation: "enrichment_datasets", names: []string{"name", "checksum", "valid"}},
		{relation: "flow_enrichments", names: []string{"flow_id", "asn", "cloud_provider"}},
		{relation: "domain_attribution_evidence", names: []string{"sensor_id", "normalized_domain", "registrable_domain", "resolved_ip", "flow_time"}},
		{relation: "asset_role_changes", names: []string{"asset_id", "previous_role", "new_role", "actor", "occurred_at"}},
		{relation: "behavioral_baselines", names: []string{"asset_id", "dimension", "state"}},
		{relation: "investigations", names: []string{"risk_score", "score_breakdown", "correlation_key", "suppressed"}},
		{relation: "investigation_evidence", names: []string{"investigation_id", "detection_id", "metadata", "observed_at"}},
		{relation: "suppressions", names: []string{"scope", "match_value", "enabled", "expires_at"}},
		{relation: "scan_differences", names: []string{"scan_id", "difference_type", "observed_at"}},
		{relation: "search_entries", names: []string{"resource_type", "resource_id", "search_vector"}},
	}
	return verifyMigrationSchemaInvariants(ctx, queryer, 6, relations, columns)
}

func verifyLegacyOperatorSecuritySchema(ctx context.Context, queryer migrationSchemaQuerier) error {
	relations := []string{
		"operator_credentials", "operator_sessions", "operator_credentials_pkey", "operator_sessions_pkey",
		"operator_sessions_token_hash_key", "operator_sessions_active_idx",
	}
	columns := []migrationColumnInvariant{
		{relation: "operator_credentials", names: []string{"id", "actor", "password_hash", "password_changed_at", "created_at"}},
		{relation: "operator_sessions", names: []string{"id", "token_hash", "csrf_hash", "actor", "created_at", "expires_at", "last_used_at", "revoked_at", "user_agent_hash"}},
	}
	return verifyMigrationSchemaInvariants(ctx, queryer, 7, relations, columns)
}

type migrationColumnInvariant struct {
	relation string
	names    []string
}

func verifyMigrationSchemaInvariants(ctx context.Context, queryer migrationSchemaQuerier, version int64, relations []string, columns []migrationColumnInvariant) error {
	for _, relation := range relations {
		var exists bool
		if err := queryer.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, relation).Scan(&exists); err != nil {
			return fmt.Errorf("verify legacy migration %d relation %s: %w", version, relation, err)
		}
		if !exists {
			return fmt.Errorf("legacy migration %d schema invariant missing relation %s", version, relation)
		}
	}
	for _, invariant := range columns {
		for _, column := range invariant.names {
			var exists bool
			if err := queryer.QueryRow(ctx, `SELECT EXISTS(
				SELECT 1 FROM pg_attribute
				WHERE attrelid=to_regclass($1) AND attname=$2 AND attnum>0 AND NOT attisdropped
			)`, invariant.relation, column).Scan(&exists); err != nil {
				return fmt.Errorf("verify legacy migration %d column %s.%s: %w", version, invariant.relation, column, err)
			}
			if !exists {
				return fmt.Errorf("legacy migration %d schema invariant missing column %s.%s", version, invariant.relation, column)
			}
		}
	}
	return nil
}
