package command

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestV13AuthAndDatasetCommandsDoNotApplyPendingMigrations(t *testing.T) {
	databaseURL := os.Getenv("OVERWATCH_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("OVERWATCH_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("command_schema_guard_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quotedSchema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(ctx, "DROP SCHEMA "+quotedSchema+" CASCADE") }()

	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	cfg := config.Default()
	cfg.Database.URL = parsed.String()

	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `DELETE FROM schema_migrations WHERE version >= 9`); err != nil {
		store.Close()
		t.Fatal(err)
	}
	store.Close()

	commands := []struct {
		name string
		run  func(Environment) int
	}{
		{name: "auth status", run: func(environment Environment) int {
			return runAuthCommand(ctx, environment, cfg, []string{"status"}, false)
		}},
		{name: "dataset list", run: func(environment Environment) int {
			return runDatasetCommand(ctx, environment, cfg, []string{"list"}, false)
		}},
	}
	for _, command := range commands {
		t.Run(command.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			status := command.run(Environment{Stdout: &stdout, Stderr: &stderr})
			if status != ExitUnavailable {
				t.Fatalf("exit=%d stdout=%q stderr=%q", status, stdout.String(), stderr.String())
			}
			for _, want := range []string{"000009_migration_integrity_repair.sql", "overwatch migrate status", "overwatch migrate up"} {
				if !strings.Contains(stderr.String(), want) {
					t.Fatalf("stderr %q does not contain %q", stderr.String(), want)
				}
			}
		})
	}

	verification, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer verification.Close()
	var applied, maximum int
	if err := verification.Pool().QueryRow(ctx, `SELECT count(*),max(version) FROM schema_migrations`).Scan(&applied, &maximum); err != nil {
		t.Fatal(err)
	}
	if applied != 8 || maximum != 8 {
		t.Fatalf("inspection commands mutated migration ledger: count=%d max=%d", applied, maximum)
	}
}
