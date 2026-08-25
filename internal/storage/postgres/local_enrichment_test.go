package postgres

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/isaiahneal/overwatch/internal/config"
	"github.com/isaiahneal/overwatch/pkg/contracts"
)

func TestConfigureLocalEnrichmentAppliesOUIAndCloudAndRetainsLastKnownGood(t *testing.T) {
	directory := t.TempDir()
	ouiPath := filepath.Join(directory, "oui.csv")
	cloudPath := filepath.Join(directory, "cloud.json")
	publicSuffixPath := filepath.Join(directory, "public_suffix_list.dat")
	if err := os.WriteFile(ouiPath, []byte("Registry,Assignment,Organization Name\nMA-L,001122,Example Devices Inc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cloud := `{"format":"overwatch-cloud-ranges-v1","version":"fixture-v1","prefixes":[{"prefix":"203.0.113.0/24","provider":"aws","service":"EC2","region":"test"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	if err := os.WriteFile(cloudPath, []byte(cloud), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicSuffixPath, []byte("test\n*.shared.test\n!direct.shared.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &Store{}
	t.Cleanup(store.Close)
	cfg := config.Enrichment{
		ASN:             config.DatasetFile{Path: filepath.Join(directory, "missing.mmdb"), Source: "fixture ASN"},
		OUI:             config.DatasetFile{Path: ouiPath, Source: "fixture OUI"},
		PublicSuffix:    config.DatasetFile{Path: publicSuffixPath, Source: "fixture PSL"},
		CloudRanges:     config.DatasetFile{Path: cloudPath, Source: "fixture cloud"},
		MaxDatasetBytes: 32 << 20,
	}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	event := contracts.Event{ObservedAt: time.Now().UTC(), Direction: "outbound", Source: contracts.Endpoint{MAC: "00:11:22:33:44:55", IP: "192.168.1.10"}, Destination: contracts.Endpoint{IP: "203.0.113.8"}, Metadata: map[string]any{}}
	enriched, flow, err := store.applyLocalEnrichment(event)
	if err != nil {
		t.Fatal(err)
	}
	if metadataString(enriched.Metadata, "vendor") != "Example Devices Inc" || metadataString(enriched.Metadata, "cloud_provider") != "aws" || flow.cloudProvider != "aws" || flow.cloudService != "EC2" || flow.datasetVersion != "fixture-v1" {
		t.Fatalf("unexpected local enrichment: metadata=%+v flow=%+v", enriched.Metadata, flow)
	}
	if suffix, registrable, subdomain := store.domainParts("api.edge.shared.test"); suffix != "edge.shared.test" || registrable != "api.edge.shared.test" || subdomain != "" {
		t.Fatalf("managed suffix parts=(%q,%q,%q)", suffix, registrable, subdomain)
	}
	if suffix, registrable, subdomain := store.domainParts("edge.shared.test"); suffix != "edge.shared.test" || registrable != "" || subdomain != "" {
		t.Fatalf("managed public-suffix hostname parts=(%q,%q,%q)", suffix, registrable, subdomain)
	}
	if managed, legacy := store.registrableDomainHints("api.edge.shared.test"); managed != "api.edge.shared.test" || legacy != "shared.test" {
		t.Fatalf("runtime registrable hints managed=%q legacy=%q", managed, legacy)
	}
	firstGeneration := store.LocalEnrichmentGeneration()
	if firstGeneration == 0 {
		t.Fatal("local enrichment generation was not activated")
	}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil || store.LocalEnrichmentGeneration() != firstGeneration {
		t.Fatalf("unchanged dataset reload generation=%d err=%v", store.LocalEnrichmentGeneration(), err)
	}
	if err := os.Remove(publicSuffixPath); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfigureLocalEnrichment(cfg); err == nil {
		t.Fatal("expected a disappeared active dataset to retain the last-known-good generation")
	}
	if store.LocalEnrichmentGeneration() != firstGeneration {
		t.Fatal("disappeared dataset advanced the active generation")
	}
	if suffix, registrable, subdomain := store.domainParts("api.edge.shared.test"); suffix != "edge.shared.test" || registrable != "api.edge.shared.test" || subdomain != "" {
		t.Fatalf("managed suffix was not retained after disappearance: parts=(%q,%q,%q)", suffix, registrable, subdomain)
	}
	if err := os.WriteFile(publicSuffixPath, []byte("test\n*.shared.test\n!direct.shared.test\n"), 0o600); err != nil {
		t.Fatal(err)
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
	if store.LocalEnrichmentGeneration() != firstGeneration {
		t.Fatal("failed replacement advanced the active generation")
	}
	replacement := `{"format":"overwatch-cloud-ranges-v1","version":"fixture-v2","prefixes":[{"prefix":"203.0.114.0/24","provider":"aws","service":"S3","region":"test"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	if err := os.WriteFile(cloudPath, []byte(replacement), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	if store.LocalEnrichmentGeneration() != firstGeneration+1 {
		t.Fatalf("replacement generation=%d want=%d", store.LocalEnrichmentGeneration(), firstGeneration+1)
	}
	store.localEnrichmentMu.RLock()
	oldMatch, err := store.cloud.Match("203.0.113.8")
	newMatch, newErr := store.cloud.Match("203.0.114.8")
	store.localEnrichmentMu.RUnlock()
	if err != nil || newErr != nil || oldMatch.Found || !newMatch.Found || newMatch.Provider != "aws" {
		t.Fatalf("hot replacement old=%+v new=%+v err=%v newErr=%v", oldMatch, newMatch, err, newErr)
	}
}

func TestConfigureLocalEnrichmentSwapsAtomicallyWithConcurrentReaders(t *testing.T) {
	directory := t.TempDir()
	firstPath := filepath.Join(directory, "cloud-a.json")
	secondPath := filepath.Join(directory, "cloud-b.json")
	write := func(path, version, prefix string) {
		t.Helper()
		document := `{"format":"overwatch-cloud-ranges-v1","version":"` + version + `","prefixes":[` +
			`{"prefix":"` + prefix + `","provider":"aws"},` +
			`{"prefix":"198.51.100.0/24","provider":"azure"},` +
			`{"prefix":"192.0.2.0/24","provider":"gcp"},` +
			`{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
		if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(firstPath, "a", "203.0.113.0/24")
	write(secondPath, "b", "203.0.114.0/24")
	store := &Store{}
	t.Cleanup(store.Close)
	cfg := config.Enrichment{CloudRanges: config.DatasetFile{Path: firstPath}, MaxDatasetBytes: 1 << 20}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	errors := make(chan error, 8)
	for reader := 0; reader < 8; reader++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for index := 0; index < 250; index++ {
				event := contracts.Event{Source: contracts.Endpoint{IP: "192.168.1.10"}, Destination: contracts.Endpoint{IP: "203.0.113.8"}, Metadata: map[string]any{}}
				if _, _, err := store.applyLocalEnrichment(event); err != nil {
					errors <- err
					return
				}
			}
		}()
	}
	for index := 0; index < 20; index++ {
		if index%2 == 0 {
			cfg.CloudRanges.Path = secondPath
		} else {
			cfg.CloudRanges.Path = firstPath
		}
		if err := store.ConfigureLocalEnrichment(cfg); err != nil {
			t.Fatal(err)
		}
	}
	wait.Wait()
	close(errors)
	for err := range errors {
		t.Fatal(err)
	}
}

func TestConfigureLocalEnrichmentDetectsSameMetadataContentReplacement(t *testing.T) {
	directory := t.TempDir()
	cloudPath := filepath.Join(directory, "cloud.json")
	first := `{"format":"overwatch-cloud-ranges-v1","version":"a","prefixes":[{"prefix":"203.0.113.0/24","provider":"aws"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	second := `{"format":"overwatch-cloud-ranges-v1","version":"b","prefixes":[{"prefix":"203.0.114.0/24","provider":"aws"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	if len(first) != len(second) {
		t.Fatalf("fixture sizes differ: %d != %d", len(first), len(second))
	}
	if err := os.WriteFile(cloudPath, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cloudPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Enrichment{CloudRanges: config.DatasetFile{Path: cloudPath}, MaxDatasetBytes: 1 << 20}
	store := &Store{}
	t.Cleanup(store.Close)
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	firstGeneration, firstDigest := store.LocalEnrichmentGeneration(), store.LocalEnrichmentDigest()
	if firstDigest == "" {
		t.Fatal("active content digest is empty")
	}
	secondStore := &Store{}
	t.Cleanup(secondStore.Close)
	if err := secondStore.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	if secondStore.LocalEnrichmentDigest() != firstDigest {
		t.Fatal("identical configured contents did not produce a process-stable digest")
	}

	if err := os.WriteFile(cloudPath, []byte(second), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(cloudPath, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	if store.LocalEnrichmentGeneration() != firstGeneration+1 {
		t.Fatalf("content-only replacement generation=%d want=%d", store.LocalEnrichmentGeneration(), firstGeneration+1)
	}
	if store.LocalEnrichmentDigest() == firstDigest {
		t.Fatal("same-size, same-mtime content replacement retained its old digest")
	}
	store.localEnrichmentMu.RLock()
	oldMatch, oldErr := store.cloud.Match("203.0.113.8")
	newMatch, newErr := store.cloud.Match("203.0.114.8")
	store.localEnrichmentMu.RUnlock()
	if oldErr != nil || newErr != nil || oldMatch.Found || !newMatch.Found {
		t.Fatalf("replacement matcher old=%+v new=%+v old_err=%v new_err=%v", oldMatch, newMatch, oldErr, newErr)
	}
}

func TestConfigureLocalEnrichmentHashesAndParsesOneImmutableABASnapshot(t *testing.T) {
	directory := t.TempDir()
	cloudPath := filepath.Join(directory, "cloud.json")
	first := `{"format":"overwatch-cloud-ranges-v1","version":"a","prefixes":[{"prefix":"203.0.113.0/24","provider":"aws"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	second := `{"format":"overwatch-cloud-ranges-v1","version":"b","prefixes":[{"prefix":"203.0.114.0/24","provider":"aws"},{"prefix":"198.51.100.0/24","provider":"azure"},{"prefix":"192.0.2.0/24","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`
	if len(first) != len(second) {
		t.Fatalf("ABA fixture sizes differ: %d != %d", len(first), len(second))
	}
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(cloudPath, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(first)
	cfg := config.Enrichment{CloudRanges: config.DatasetFile{Path: cloudPath}, MaxDatasetBytes: 1 << 20}
	store := &Store{}
	t.Cleanup(store.Close)
	store.localEnrichmentAfterSnapshot = func() { write(second) }
	store.localEnrichmentAfterParse = func() { write(first) }
	if err := store.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	store.localEnrichmentAfterSnapshot = nil
	store.localEnrichmentAfterParse = nil

	store.localEnrichmentMu.RLock()
	firstMatch, firstErr := store.cloud.Match("203.0.113.8")
	secondMatch, secondErr := store.cloud.Match("203.0.114.8")
	store.localEnrichmentMu.RUnlock()
	if firstErr != nil || secondErr != nil || !firstMatch.Found || secondMatch.Found {
		t.Fatalf("ABA snapshot first=%+v second=%+v first_err=%v second_err=%v", firstMatch, secondMatch, firstErr, secondErr)
	}

	comparison := &Store{}
	t.Cleanup(comparison.Close)
	if err := comparison.ConfigureLocalEnrichment(cfg); err != nil {
		t.Fatal(err)
	}
	if store.LocalEnrichmentDigest() == "" || store.LocalEnrichmentDigest() != comparison.LocalEnrichmentDigest() {
		t.Fatalf("ABA digest=%q want immutable first-content digest=%q", store.LocalEnrichmentDigest(), comparison.LocalEnrichmentDigest())
	}
}
