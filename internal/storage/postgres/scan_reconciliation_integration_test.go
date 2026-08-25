package postgres

import (
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/storage"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestV12ReconcileInterruptedScansClosesOnlyNonTerminalRecords(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	startedAt := time.Date(2026, 8, 25, 17, 0, 0, 0, time.UTC)
	for _, status := range []string{"queued", "running", "completed"} {
		scan := contracts.ScanRun{
			ID:               "reconcile-" + status,
			SensorID:         "reconcile-sensor",
			Initiator:        "integration-test",
			Profile:          "routine",
			AuthorizedScope:  "192.168.50.10/32",
			ActualTargets:    []string{"192.168.50.10"},
			ScannerBackend:   "nmap",
			ScannerVersion:   "fixture",
			Status:           status,
			StartedAt:        startedAt,
			TargetCount:      1,
			BatchCount:       1,
			EffectiveOptions: map[string]any{},
		}
		if err := store.CreateScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	interruptedAt := startedAt.Add(time.Hour)
	count, err := store.ReconcileInterruptedScans(ctx, interruptedAt)
	if err != nil || count != 2 {
		t.Fatalf("reconciled=%d err=%v", count, err)
	}
	page, err := store.ListScans(ctx, storage.ListOptions{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]contracts.ScanRun{}
	for _, scan := range page.Items {
		statuses[scan.ID] = scan
	}
	for _, prior := range []string{"queued", "running"} {
		scan := statuses["reconcile-"+prior]
		if scan.Status != "failed" || scan.FinishedAt == nil || !scan.FinishedAt.Equal(interruptedAt) || len(scan.Errors) != 1 {
			t.Fatalf("reconciled %s scan=%+v", prior, scan)
		}
	}
	if scan := statuses["reconcile-completed"]; scan.Status != "completed" || scan.FinishedAt != nil || len(scan.Errors) != 0 {
		t.Fatalf("terminal scan changed: %+v", scan)
	}
	count, err = store.ReconcileInterruptedScans(ctx, interruptedAt.Add(time.Minute))
	if err != nil || count != 0 {
		t.Fatalf("idempotent reconciliation count=%d err=%v", count, err)
	}
}
