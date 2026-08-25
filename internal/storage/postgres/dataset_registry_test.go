package postgres

import (
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestV12DatasetRegistryReportsExpiredValidStateAsStale(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	validatedAt := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	expiresAt := validatedAt.Add(24 * time.Hour)
	recordCount := int64(42)
	if err := store.UpsertDataset(ctx, contracts.DatasetState{
		Name:            "oui-stale-fixture",
		Type:            "vendor-prefix",
		Source:          "fixture",
		LocalPath:       "/var/lib/overwatch/oui.csv",
		Format:          "ieee-registry-csv",
		Version:         "fixture-v1",
		Checksum:        "sha256:fixture",
		LastValidatedAt: &validatedAt,
		ExpiresAt:       &expiresAt,
		RecordCount:     &recordCount,
		Valid:           true,
	}); err != nil {
		t.Fatalf("upsert stale dataset: %v", err)
	}

	items, err := store.ListDatasets(ctx)
	if err != nil {
		t.Fatalf("list datasets: %v", err)
	}
	if len(items) != 1 || !items[0].Valid || !items[0].Stale || items[0].ExpiresAt == nil || !items[0].ExpiresAt.Equal(expiresAt) {
		t.Fatalf("stale dataset state=%+v", items)
	}
}
