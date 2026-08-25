package command

import (
	"context"
	"fmt"
	"strings"

	"github.com/isaiahneal/overwatch/internal/storage/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

// requireCurrentSchema is the non-mutating database boundary for commands that
// consume the current schema but are not authorized to upgrade it. Only
// `migrate up` and control-plane startup apply pending migrations.
func requireCurrentSchema(ctx context.Context, pool *pgxpool.Pool) error {
	status, err := postgres.Status(ctx, pool)
	if err != nil {
		return fmt.Errorf("inspect database schema with 'overwatch migrate status': %w", err)
	}
	return requireCurrentMigrationStatus(status)
}

func requireCurrentMigrationStatus(status postgres.MigrationStatus) error {
	if len(status.Pending) == 0 {
		return nil
	}
	return fmt.Errorf(
		"database schema is not current; pending migrations: %s; review with 'overwatch migrate status', then apply with 'overwatch migrate up'",
		strings.Join(status.Pending, ", "),
	)
}
