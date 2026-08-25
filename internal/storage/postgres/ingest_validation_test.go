package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestCanonicalizeEventMACsBeforePersistence(t *testing.T) {
	t.Parallel()

	event, err := canonicalizeEventMACs(contracts.Event{
		Source:      contracts.Endpoint{MAC: "AA-BB-CC-DD-EE-FF"},
		Destination: contracts.Endpoint{MAC: "0011.2233.4455"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if event.Source.MAC != "aa:bb:cc:dd:ee:ff" || event.Destination.MAC != "00:11:22:33:44:55" {
		t.Fatalf("canonical endpoints source=%q destination=%q", event.Source.MAC, event.Destination.MAC)
	}

	for _, candidate := range []contracts.Event{
		{Source: contracts.Endpoint{MAC: "02:00:00:ff:fe:00:00:01"}},
		{Destination: contracts.Endpoint{MAC: "02:00:00:ff:fe:00:00:02"}},
	} {
		if _, err := canonicalizeEventMACs(candidate); err == nil || !strings.Contains(err.Error(), "48-bit MAC address") {
			t.Fatalf("canonicalizeEventMACs(%+v) error = %v, want EUI-64 rejection", candidate, err)
		}
	}
}

func TestV12IngestRejectsFutureEvidenceAgainstStoreClock(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 8, 25, 16, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return fixedNow }
	event := hardeningEvent("future-storage-boundary", fixedNow.Add(11*time.Minute))
	if _, err := store.Ingest(ctx, event); err == nil || !strings.Contains(err.Error(), "future") {
		t.Fatalf("Ingest future event error = %v, want future timestamp rejection", err)
	}
	var persisted int
	if err := store.Pool().QueryRow(context.Background(), `SELECT count(*) FROM observations WHERE event_id=$1`, event.EventID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("future event persisted %d observations", persisted)
	}
}
