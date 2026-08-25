package postgres

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

const (
	suppressionRaceRule        = "network.suppression_race"
	suppressionRaceDestination = "203.0.113.240"
)

var suppressionRaceOccurredAt = time.Date(2029, 12, 31, 21, 0, 0, 0, time.UTC)

type advisoryLockIdentity struct {
	database int64
	classID  int64
	objectID int64
	subID    int16
}

func TestV13SuppressionMutationSerializesConcurrentCorrelation(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		store, ctx := openIsolatedIntegrationStore(t)
		if err := Migrate(ctx, store.Pool()); err != nil {
			t.Fatal(err)
		}
		gate, gateIdentity := installSuppressionMutationAuditGate(t, ctx, store, "suppression.created")
		policyTime := store.currentTime()
		expiresAt := policyTime.Add(time.Hour)
		mutationDone := make(chan error, 1)
		go func() {
			_, err := store.CreateSuppression(ctx, contracts.Suppression{
				Scope: "rule", MatchValue: suppressionRaceRule, Reason: "serialize create with live correlation", Actor: "integration", ExpiresAt: &expiresAt,
			})
			mutationDone <- err
		}()

		waitForSuppressionMutationGate(t, ctx, store, gateIdentity, mutationDone)
		correlationPID, correlationDone := startSuppressionRaceCorrelation(t, ctx, store, policyTime, "create")
		waitForSuppressionCorrelationLock(t, ctx, store, correlationPID, correlationDone)
		if err := gate.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		awaitSuppressionRaceResult(t, "create suppression", mutationDone)
		awaitSuppressionRaceResult(t, "create correlation", correlationDone)
		assertSuppressionRaceInvestigation(t, ctx, store, true, 1)
	})

	for _, operation := range []string{"delete", "expiry"} {
		t.Run(operation, func(t *testing.T) {
			store, ctx := openIsolatedIntegrationStore(t)
			if err := Migrate(ctx, store.Pool()); err != nil {
				t.Fatal(err)
			}
			policyTime := store.currentTime()
			seedSuppressionRaceCorrelation(t, ctx, store, policyTime, operation+"-seed")
			expiresAt := policyTime.Add(time.Minute)
			created, err := store.CreateSuppression(ctx, contracts.Suppression{
				Scope: "rule", MatchValue: suppressionRaceRule, Reason: "serialize removal with live correlation", Actor: "integration", ExpiresAt: &expiresAt,
			})
			if err != nil {
				t.Fatal(err)
			}
			assertSuppressionRaceInvestigation(t, ctx, store, true, 1)

			var gate pgx.Tx
			var gateIdentity advisoryLockIdentity
			mutationDone := make(chan error, 1)
			correlationTime := policyTime
			if operation == "delete" {
				gate, gateIdentity = installSuppressionMutationAuditGate(t, ctx, store, "suppression.disabled")
				go func() { mutationDone <- store.DeleteSuppression(ctx, created.ID, "integration") }()
			} else {
				gate, gateIdentity = installSuppressionMutationInvestigationGate(t, ctx, store)
				correlationTime = policyTime.Add(2 * time.Minute)
				store.now = func() time.Time { return correlationTime }
				go func() { mutationDone <- store.refreshInvestigationSuppressions(ctx) }()
			}

			waitForSuppressionMutationGate(t, ctx, store, gateIdentity, mutationDone)
			correlationPID, correlationDone := startSuppressionRaceCorrelation(t, ctx, store, correlationTime, operation)
			waitForSuppressionCorrelationLock(t, ctx, store, correlationPID, correlationDone)
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			awaitSuppressionRaceResult(t, operation+" suppression", mutationDone)
			awaitSuppressionRaceResult(t, operation+" correlation", correlationDone)
			assertSuppressionRaceInvestigation(t, ctx, store, false, 2)
		})
	}
}

func installSuppressionMutationAuditGate(t *testing.T, ctx context.Context, store *Store, action string) (pgx.Tx, advisoryLockIdentity) {
	t.Helper()
	gate, identity, functionName := installSuppressionMutationGate(t, ctx, store)
	statement := fmt.Sprintf(`CREATE TRIGGER suppression_mutation_test_trigger
		AFTER INSERT ON audit_events FOR EACH ROW WHEN (NEW.action='%s')
		EXECUTE FUNCTION %s()`, action, functionName)
	if _, err := store.Pool().Exec(ctx, statement); err != nil {
		_ = gate.Rollback(ctx)
		t.Fatal(err)
	}
	return gate, identity
}

func installSuppressionMutationInvestigationGate(t *testing.T, ctx context.Context, store *Store) (pgx.Tx, advisoryLockIdentity) {
	t.Helper()
	gate, identity, functionName := installSuppressionMutationGate(t, ctx, store)
	statement := fmt.Sprintf(`CREATE TRIGGER suppression_mutation_test_trigger
		AFTER UPDATE OF suppressed ON investigations FOR EACH ROW
		WHEN (OLD.suppressed IS DISTINCT FROM NEW.suppressed)
		EXECUTE FUNCTION %s()`, functionName)
	if _, err := store.Pool().Exec(ctx, statement); err != nil {
		_ = gate.Rollback(ctx)
		t.Fatal(err)
	}
	return gate, identity
}

func installSuppressionMutationGate(t *testing.T, ctx context.Context, store *Store) (pgx.Tx, advisoryLockIdentity, string) {
	t.Helper()
	gateKey := time.Now().UnixNano()
	functionName := fmt.Sprintf("suppression_mutation_test_gate_%d", gateKey)
	statement := fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(%d);
			RETURN NEW;
		END
	$$`, functionName, gateKey)
	if _, err := store.Pool().Exec(ctx, statement); err != nil {
		t.Fatal(err)
	}
	gate, err := store.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.Rollback(ctx) })
	if _, err := gate.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, gateKey); err != nil {
		_ = gate.Rollback(ctx)
		t.Fatal(err)
	}
	var identity advisoryLockIdentity
	if err := gate.QueryRow(ctx, `SELECT database::bigint,classid::bigint,objid::bigint,objsubid
		FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND granted`).Scan(
		&identity.database, &identity.classID, &identity.objectID, &identity.subID,
	); err != nil {
		_ = gate.Rollback(ctx)
		t.Fatal(err)
	}
	return gate, identity, functionName
}

func waitForSuppressionMutationGate(t *testing.T, ctx context.Context, store *Store, identity advisoryLockIdentity, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("suppression mutation returned before the post-recompute gate: %v", err)
		default:
		}
		var waiting bool
		err := store.Pool().QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM pg_locks waiting
			WHERE waiting.locktype='advisory' AND NOT waiting.granted AND waiting.mode='ExclusiveLock'
				AND waiting.database=$1::oid AND waiting.classid=$2::oid AND waiting.objid=$3::oid AND waiting.objsubid=$4
				AND EXISTS (
					SELECT 1 FROM pg_locks held WHERE held.pid=waiting.pid
						AND held.locktype='advisory' AND held.granted AND held.mode='ExclusiveLock'
						AND (held.classid,held.objid,held.objsubid)<>(waiting.classid,waiting.objid,waiting.objsubid)
				)
		)`, identity.database, identity.classID, identity.objectID, identity.subID).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("suppression mutation did not reach the deterministic post-recompute gate while holding the exclusive recomputation lock")
}

func startSuppressionRaceCorrelation(t *testing.T, ctx context.Context, store *Store, policyTime time.Time, suffix string) (int, <-chan error) {
	t.Helper()
	tx, err := store.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer func() { _ = tx.Rollback(ctx) }()
		metadata := map[string]any{"destination_ip": suppressionRaceDestination, "subject": suppressionRaceDestination}
		_, err := upsertDetectionWithMetadata(withPolicyTime(ctx, policyTime), tx, suppressionRaceRule, "Suppression race", "medium", 1, "", "race fixture", "inspect", nil, metadata, "suppression-race-"+suffix, suppressionRaceOccurredAt)
		if err == nil {
			err = tx.Commit(ctx)
		}
		done <- err
	}()
	return pid, done
}

func waitForSuppressionCorrelationLock(t *testing.T, ctx context.Context, store *Store, pid int, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("correlation returned before waiting for the suppression mutation: %v", err)
		default:
		}
		var waiting bool
		if err := store.Pool().QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND mode='ShareLock' AND NOT granted
		)`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("live correlation did not wait for the exclusive suppression recomputation lock")
}

func seedSuppressionRaceCorrelation(t *testing.T, ctx context.Context, store *Store, policyTime time.Time, suffix string) {
	t.Helper()
	_, done := startSuppressionRaceCorrelation(t, ctx, store, policyTime, suffix)
	awaitSuppressionRaceResult(t, "seed correlation", done)
}

func awaitSuppressionRaceResult(t *testing.T, operation string, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", operation, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", operation)
	}
}

func assertSuppressionRaceInvestigation(t *testing.T, ctx context.Context, store *Store, wantSuppressed bool, wantOccurrences int) {
	t.Helper()
	metadata := map[string]any{"destination_ip": suppressionRaceDestination, "subject": suppressionRaceDestination}
	correlationKey := investigationCorrelationKey(suppressionRaceRule, "", suppressionRaceDestination, metadata, suppressionRaceOccurredAt)
	var risk, occurrences int
	var suppressed bool
	if err := store.Pool().QueryRow(ctx, `SELECT risk_score,suppressed,occurrence_count FROM investigations WHERE correlation_key=$1`, correlationKey).Scan(&risk, &suppressed, &occurrences); err != nil {
		t.Fatal(err)
	}
	if suppressed != wantSuppressed || (wantSuppressed && risk != 0) || (!wantSuppressed && risk == 0) || occurrences != wantOccurrences {
		t.Fatalf("race investigation risk=%d suppressed=%t occurrences=%d want_suppressed=%t want_occurrences=%d", risk, suppressed, occurrences, wantSuppressed, wantOccurrences)
	}
}
