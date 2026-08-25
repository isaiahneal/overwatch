package command

import (
	"bytes"
	"strings"
	"testing"

	"github.com/isaiahneal/overwatch/internal/storage/postgres"
)

func TestWriteMigrationStatusListsEveryPendingMigration(t *testing.T) {
	var output bytes.Buffer
	writeMigrationStatus(&output, postgres.MigrationStatus{
		Current: 8,
		Pending: []string{
			"000009_migration_integrity_repair.sql",
			"000010_targeted_suppression_recomputation.sql",
		},
	})

	want := "Current migration: 8\nPending: 2\n" +
		"- 000009_migration_integrity_repair.sql\n" +
		"- 000010_targeted_suppression_recomputation.sql\n"
	if output.String() != want {
		t.Fatalf("migration status output = %q, want %q", output.String(), want)
	}
}

func TestWriteMigrationStatusWithNoPendingMigrations(t *testing.T) {
	var output bytes.Buffer
	writeMigrationStatus(&output, postgres.MigrationStatus{Current: 12})

	want := "Current migration: 12\nPending: 0\n"
	if output.String() != want {
		t.Fatalf("migration status output = %q, want %q", output.String(), want)
	}
}

func TestRequireCurrentMigrationStatusProvidesNonMutatingUpgradeGuidance(t *testing.T) {
	status := postgres.MigrationStatus{
		Current: 8,
		Pending: []string{
			"000009_migration_integrity_repair.sql",
			"000010_targeted_suppression_recomputation.sql",
		},
	}
	err := requireCurrentMigrationStatus(status)
	if err == nil {
		t.Fatal("pending schema was accepted")
	}
	for _, want := range []string{
		"000009_migration_integrity_repair.sql",
		"000010_targeted_suppression_recomputation.sql",
		"overwatch migrate status",
		"overwatch migrate up",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("schema guidance %q does not contain %q", err, want)
		}
	}
	if err := requireCurrentMigrationStatus(postgres.MigrationStatus{Current: 12}); err != nil {
		t.Fatalf("current schema rejected: %v", err)
	}
}
