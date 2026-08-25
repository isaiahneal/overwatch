package command

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/internal/storage/postgres"
)

func runRetention(ctx context.Context, environment Environment, cfg config.Config, args []string, jsonOutput bool) int {
	flags := flag.NewFlagSet("retention run", flag.ContinueOnError)
	flags.SetOutput(environment.Stderr)
	dryRun := flags.Bool("dry-run", false, "report eligible rows without deleting them")
	if len(args) == 0 || args[0] != "run" || flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return usageError(environment, "usage: overwatch retention run [--dry-run]")
	}
	store, err := postgres.Open(ctx, cfg.Database)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	defer store.Close()
	result, err := store.RunRetention(ctx, cfg.Retention, time.Now(), *dryRun)
	if err != nil {
		fmt.Fprintln(environment.Stderr, err)
		return ExitUnavailable
	}
	if jsonOutput {
		writePrettyJSON(environment.Stdout, result)
	} else {
		fmt.Fprintf(environment.Stdout, "Retention complete (dry-run=%v): observations=%d flows=%d audit=%d quarantine=%d\n", result.DryRun, result.DeletedCounts["observations"], result.DeletedCounts["flows"], result.DeletedCounts["audit_events"], result.DeletedCounts["ingestion_failures"])
	}
	return ExitOK
}
