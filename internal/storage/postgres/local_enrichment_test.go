package postgres

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestConfigureLocalEnrichmentAppliesOUIAndCloudAndRetainsLastKnownGood(t *testing.T) {
	directory := t.TempDir()
	ouiPath := filepath.Join(directory, "oui.csv")
	cloudPath := filepath.Join(directory, "cloud.json")
	if err := os.WriteFile(ouiPath, []byte("Registry,Assignment,Organization Name\nMA-L,001122,Example Devices Inc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cloud := `{"format":"overwatch-cloud-ranges-v1","version":"fixture-v1","prefixes":[{"prefix":"203.0.113.0/24","provider":"aws","service":"EC2","region":"test"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	if err := os.WriteFile(cloudPath, []byte(cloud), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &Store{}
	t.Cleanup(func() {
		if store.asn != nil {
			_ = store.asn.Close()
		}
	})
	cfg := config.Enrichment{
		ASN:             config.DatasetFile{Path: filepath.Join(directory, "missing.mmdb"), Source: "fixture ASN"},
		OUI:             config.DatasetFile{Path: ouiPath, Source: "fixture OUI"},
		CloudRanges:     config.DatasetFile{Path: cloudPath, Source: "fixture cloud"},
		MaxDatasetBytes: 32 << 20,
	}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	event := contracts.Event{ObservedAt: time.Now().UTC(), Source: contracts.Endpoint{MAC: "00:11:22:33:44:55"}, Destination: contracts.Endpoint{IP: "203.0.113.8"}, Metadata: map[string]any{}}
	enriched, flow, err := store.applyLocalEnrichment(event)
	if err != nil {
		t.Fatal(err)
	}
	if metadataString(enriched.Metadata, "vendor") != "Example Devices Inc" || metadataString(enriched.Metadata, "cloud_provider") != "aws" || flow.cloudProvider != "aws" || flow.cloudService != "EC2" || flow.datasetVersion != "fixture-v1" {
		t.Fatalf("unexpected local enrichment: metadata=%+v flow=%+v", enriched.Metadata, flow)
	}

	badPath := filepath.Join(directory, "bad-cloud.json")
	if err := os.WriteFile(badPath, []byte(`{"format":"overwatch-cloud-ranges-v1","prefixes":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := cfg
	bad.CloudRanges.Path = badPath
	if err := store.ConfigureLocalEnrichment(bad); err == nil {
		t.Fatal("expected malformed replacement to fail")
	}
	match, err := store.cloud.Match("203.0.113.8")
	if err != nil || !match.Found || match.Provider != "aws" {
		t.Fatalf("last-known-good matcher was not retained: match=%+v err=%v", match, err)
	}
}
