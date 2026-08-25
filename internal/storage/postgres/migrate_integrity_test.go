package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	canonicalHomeLabIntelligenceChecksum = "f64d487efffc2c44791d578650f8c93c90b36b7dd250c5e12212ed0344358f27"
	canonicalOperatorSecurityChecksum    = "554e07a1482d1292421c67b06ec9aaefc953a7f3c4f1da3cfed1d7bf8a6eda57"
)

func TestV12MigrationIntegrityCleanDatabase(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	status, err := Status(ctx, store.Pool())
	if err != nil || status.Current != 12 || len(status.Pending) != 0 {
		t.Fatalf("clean migration status=%+v err=%v", status, err)
	}

	definitions, err := migrationDefinitions()
	if err != nil {
		t.Fatal(err)
	}
	var ledgerCount int
	if err := store.Pool().QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&ledgerCount); err != nil {
		t.Fatal(err)
	}
	if ledgerCount != len(definitions) {
		t.Fatalf("migration ledger rows=%d want=%d", ledgerCount, len(definitions))
	}
	for _, definition := range definitions {
		var name, checksum string
		if err := store.Pool().QueryRow(ctx, `SELECT name,checksum FROM schema_migrations WHERE version=$1`, definition.Version).Scan(&name, &checksum); err != nil {
			t.Fatal(err)
		}
		if name != definition.Name || checksum != definition.Checksum {
			t.Fatalf("migration %d ledger name=%q checksum=%q want name=%q checksum=%q", definition.Version, name, checksum, definition.Name, definition.Checksum)
		}
	}
}

func TestV12MigrationIntegrityRepairsExactLegacyChecksums(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	createMigrationIntegrityLedger(t, ctx, store.Pool())
	applyCanonicalMigrationsThrough(t, ctx, store.Pool(), 5)
	installLegacyMigration(t, ctx, store.Pool(), 6)
	installLegacyMigration(t, ctx, store.Pool(), 7)
	if err := applyMigration(ctx, store.Pool(), "000008_search_and_quarantine_hardening.sql"); err != nil {
		t.Fatal(err)
	}

	before, err := Status(ctx, store.Pool())
	if err != nil || before.Current != 8 || len(before.Pending) != 4 || before.Pending[0] != "000009_migration_integrity_repair.sql" || before.Pending[1] != "000010_targeted_suppression_recomputation.sql" || before.Pending[2] != "000011_reenrichment_provenance.sql" || before.Pending[3] != "000012_local_enrichment_activation_order.sql" {
		t.Fatalf("legacy status before repair=%+v err=%v", before, err)
	}
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("repair exact legacy migration state: %v", err)
	}
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("rerun repaired migrations: %v", err)
	}

	assertMigrationLedgerChecksum(t, ctx, store.Pool(), 6, canonicalHomeLabIntelligenceChecksum)
	assertMigrationLedgerChecksum(t, ctx, store.Pool(), 7, canonicalOperatorSecurityChecksum)
	for _, index := range []string{"detections_asset_time_idx", "scan_differences_asset_time_idx"} {
		var exists bool
		if err := store.Pool().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, index).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("repair migration did not create %s", index)
		}
	}
	after, err := Status(ctx, store.Pool())
	if err != nil || after.Current != 12 || len(after.Pending) != 0 {
		t.Fatalf("legacy status after repair=%+v err=%v", after, err)
	}
}

func TestV12MigrationIntegrityRejectsUnrelatedChecksum(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	createMigrationIntegrityLedger(t, ctx, store.Pool())
	applyCanonicalMigrationsThrough(t, ctx, store.Pool(), 8)
	if _, err := store.Pool().Exec(ctx, `UPDATE schema_migrations SET checksum=$2 WHERE version=$1`, 6, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := Status(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), "not an explicitly allowed legacy value") {
		t.Fatalf("unrelated checksum status error=%v", err)
	}
	if err := Migrate(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), "not an explicitly allowed legacy value") {
		t.Fatalf("unrelated checksum migrate error=%v", err)
	}
}

func TestV12MigrationIntegrityRejectsLegacyChecksumWithoutSchema(t *testing.T) {
	t.Run("home-lab-index", func(t *testing.T) {
		store, ctx := openIsolatedIntegrationStore(t)
		createMigrationIntegrityLedger(t, ctx, store.Pool())
		applyCanonicalMigrationsThrough(t, ctx, store.Pool(), 5)
		installLegacyMigration(t, ctx, store.Pool(), 6)
		if _, err := store.Pool().Exec(ctx, `DROP INDEX flows_community_time_idx`); err != nil {
			t.Fatal(err)
		}
		if _, err := Status(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), "schema invariant missing relation flows_community_time_idx") {
			t.Fatalf("legacy v6 status error=%v", err)
		}
		if err := Migrate(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), "schema invariant missing relation flows_community_time_idx") {
			t.Fatalf("legacy v6 migrate error=%v", err)
		}
	})

	t.Run("operator-session-index", func(t *testing.T) {
		store, ctx := openIsolatedIntegrationStore(t)
		createMigrationIntegrityLedger(t, ctx, store.Pool())
		applyCanonicalMigrationsThrough(t, ctx, store.Pool(), 6)
		installLegacyMigration(t, ctx, store.Pool(), 7)
		if _, err := store.Pool().Exec(ctx, `DROP INDEX operator_sessions_active_idx`); err != nil {
			t.Fatal(err)
		}
		if _, err := Status(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), "schema invariant missing relation operator_sessions_active_idx") {
			t.Fatalf("legacy v7 status error=%v", err)
		}
		if err := Migrate(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), "schema invariant missing relation operator_sessions_active_idx") {
			t.Fatalf("legacy v7 migrate error=%v", err)
		}
	})
}

func TestV12MigrationStatusSurfacesAppliedLedgerDrift(t *testing.T) {
	tests := []struct {
		name   string
		mutate string
		want   string
	}{
		{name: "checksum", mutate: `UPDATE schema_migrations SET checksum='drift' WHERE version=8`, want: "checksum drift"},
		{name: "name", mutate: `UPDATE schema_migrations SET name='000008_renamed.sql' WHERE version=8`, want: "name drift"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, ctx := openIsolatedIntegrationStore(t)
			if err := Migrate(ctx, store.Pool()); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Pool().Exec(ctx, test.mutate); err != nil {
				t.Fatal(err)
			}
			if _, err := Status(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("status drift error=%v want substring %q", err, test.want)
			}
		})
	}
}

func TestV13MigrateRejectsUnknownVersionAndHistoricalGapBeforeApplying(t *testing.T) {
	tests := []struct {
		name   string
		mutate string
		want   string
	}{
		{
			name:   "unknown-version",
			mutate: `INSERT INTO schema_migrations(version,name,checksum) VALUES(999,'000999_unknown.sql','unknown')`,
			want:   "unknown applied version 999",
		},
		{
			name:   "historical-gap",
			mutate: `DELETE FROM schema_migrations WHERE version=2`,
			want:   "missing version 2",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, ctx := openIsolatedIntegrationStore(t)
			if err := Migrate(ctx, store.Pool()); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Pool().Exec(ctx, test.mutate); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(ctx, store.Pool()); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("migrate error=%v want substring %q", err, test.want)
			}
		})
	}
}

func createMigrationIntegrityLedger(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (version bigint PRIMARY KEY, name text NOT NULL, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
}

func applyCanonicalMigrationsThrough(t *testing.T, ctx context.Context, pool *pgxpool.Pool, maximum int64) {
	t.Helper()
	definitions, err := migrationDefinitions()
	if err != nil {
		t.Fatal(err)
	}
	for _, definition := range definitions {
		if definition.Version > maximum {
			break
		}
		if err := applyMigration(ctx, pool, definition.Name); err != nil {
			t.Fatalf("apply canonical migration %s: %v", definition.Name, err)
		}
	}
}

func installLegacyMigration(t *testing.T, ctx context.Context, pool *pgxpool.Pool, version int64) {
	t.Helper()
	var name, checksum, contents string
	switch version {
	case 6:
		name = "000006_home_lab_intelligence.sql"
		checksum = legacyHomeLabIntelligenceChecksum
		definition, err := loadMigrationDefinition(name)
		if err != nil {
			t.Fatal(err)
		}
		if definition.Checksum != canonicalHomeLabIntelligenceChecksum {
			t.Fatalf("canonical migration 6 checksum=%s", definition.Checksum)
		}
		contents = string(definition.Contents)
		for _, statement := range []string{
			"CREATE INDEX detections_asset_time_idx ON detections (asset_id, last_occurrence DESC, id DESC) WHERE asset_id IS NOT NULL;\n",
			"CREATE INDEX scan_differences_asset_time_idx ON scan_differences (asset_id, observed_at DESC, id DESC) WHERE asset_id IS NOT NULL;\n",
		} {
			if !strings.Contains(contents, statement) {
				t.Fatalf("canonical migration 6 is missing expected repair statement %q", statement)
			}
			contents = strings.Replace(contents, statement, "", 1)
		}
	case 7:
		name = "000007_operator_security.sql"
		checksum = legacyOperatorSecurityChecksum
		definition, err := loadMigrationDefinition(name)
		if err != nil {
			t.Fatal(err)
		}
		if definition.Checksum != canonicalOperatorSecurityChecksum {
			t.Fatalf("canonical migration 7 checksum=%s", definition.Checksum)
		}
		contents = string(definition.Contents) + "\n"
	default:
		t.Fatalf("unsupported legacy migration %d", version)
	}
	sum := sha256.Sum256([]byte(contents))
	if actual := hex.EncodeToString(sum[:]); actual != checksum {
		t.Fatalf("legacy migration %d checksum=%s want=%s", version, actual, checksum)
	}
	if _, err := pool.Exec(ctx, contents); err != nil {
		t.Fatalf("execute legacy migration %d: %v", version, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version,name,checksum) VALUES($1,$2,$3)`, version, name, checksum); err != nil {
		t.Fatal(err)
	}
}

func assertMigrationLedgerChecksum(t *testing.T, ctx context.Context, pool *pgxpool.Pool, version int64, want string) {
	t.Helper()
	var checksum string
	if err := pool.QueryRow(ctx, `SELECT checksum FROM schema_migrations WHERE version=$1`, version).Scan(&checksum); err != nil {
		t.Fatal(err)
	}
	if checksum != want {
		t.Fatalf("migration %d checksum=%s want=%s", version, checksum, want)
	}
}
