package spool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestReplayOrderCorruptionAndOverflow(t *testing.T) {
	directory := t.TempDir()
	spool, err := Open(directory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second"} {
		if err := spool.Enqueue(contracts.Event{SchemaVersion: 1, EventID: id, IdempotencyKey: id, SensorID: "sensor", Kind: contracts.EventNetworkObservation, ObservedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, "000-corrupt.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var order []string
	count, err := spool.Replay(context.Background(), func(_ context.Context, event contracts.Event) error {
		order = append(order, event.EventID)
		return nil
	})
	if err != nil || count != 2 || len(order) != 2 || order[0] != "first" || order[1] != "second" {
		t.Fatalf("unexpected replay: count=%d order=%v err=%v", count, order, err)
	}
	stats, err := spool.Stats()
	if err != nil || stats.Quarantined != 1 || stats.Events != 0 {
		t.Fatalf("unexpected stats: %+v err=%v", stats, err)
	}
	large := contracts.Event{EventID: "large", Metadata: map[string]any{"blob": string(make([]byte, 1<<20))}}
	if err := spool.Enqueue(large); !errors.Is(err, ErrFull) {
		t.Fatalf("expected overflow, got %v", err)
	}
}

func TestReplayStopsOnSendFailure(t *testing.T) {
	spool, _ := Open(t.TempDir(), 1<<20)
	_ = spool.Enqueue(contracts.Event{EventID: "event-1"})
	expected := errors.New("offline")
	count, err := spool.Replay(context.Background(), func(context.Context, contracts.Event) error { return expected })
	if count != 0 || !errors.Is(err, expected) {
		t.Fatalf("unexpected replay failure: count=%d err=%v", count, err)
	}
	stats, _ := spool.Stats()
	if stats.Events != 1 {
		t.Fatal("failed event was not retained")
	}
}

func TestInspectDoesNotCreateMissingSpool(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "missing")
	stats, err := Inspect(directory, 1<<20)
	if err != nil || stats.Events != 0 || stats.MaxBytes != 1<<20 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only inspection created the spool: %v", err)
	}
}
