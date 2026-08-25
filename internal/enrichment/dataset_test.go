package enrichment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestAtomicCloudDatasetKeepsLastKnownGoodOnFailure(t *testing.T) {
	dataset, err := NewAtomicCloudDataset(4096, 10)
	if err != nil {
		t.Fatal(err)
	}
	updatedAt := time.Date(2026, 8, 25, 5, 0, 0, 0, time.UTC)
	good := []byte("203.0.113.0/24\n")
	digest := sha256.Sum256(good)
	info, err := dataset.Import(CloudFormatCloudflare, "Cloudflare fixture", good, "sha256:"+hex.EncodeToString(digest[:]), updatedAt)
	if err != nil || info.Entries != 1 || info.SHA256 == "" {
		t.Fatalf("info=%+v err=%v", info, err)
	}
	if _, err := dataset.Import(CloudFormatCloudflare, "broken replacement", []byte("not-a-prefix\n"), "", updatedAt.Add(time.Hour)); err == nil {
		t.Fatal("malformed replacement was accepted")
	}
	if _, err := dataset.Import(CloudFormatCloudflare, "checksum mismatch", []byte("198.51.100.0/24\n"), strings.Repeat("0", 64), updatedAt.Add(time.Hour)); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
	match, err := dataset.Match("203.0.113.7")
	if err != nil || !match.Found || dataset.Info() != info {
		t.Fatalf("last-known-good match=%+v info=%+v err=%v", match, dataset.Info(), err)
	}
}

func TestAtomicOUIDatasetKeepsLastKnownGoodOnFailure(t *testing.T) {
	dataset, err := NewAtomicOUIDataset(4096, 10)
	if err != nil {
		t.Fatal(err)
	}
	updatedAt := time.Date(2026, 8, 25, 6, 0, 0, 0, time.UTC)
	info, err := dataset.ImportCSV("IEEE fixture", []byte(ouiFixture), "", updatedAt)
	if err != nil || info.Entries != 4 {
		t.Fatalf("info=%+v err=%v", info, err)
	}
	if _, err := dataset.ImportCSV("broken", []byte("bad,header\n"), "", updatedAt.Add(time.Hour)); err == nil {
		t.Fatal("malformed OUI replacement was accepted")
	}
	match, err := dataset.Lookup("00:11:22:af:00:01")
	if err != nil || !match.Found || match.Organization != "Fixture Networks" || dataset.Info() != info {
		t.Fatalf("last-known-good match=%+v info=%+v err=%v", match, dataset.Info(), err)
	}
}

func TestAtomicDatasetImportLimits(t *testing.T) {
	if _, err := NewAtomicCloudDataset(DefaultMaxDatasetBytes+1, 1); err == nil {
		t.Fatal("unbounded byte limit was accepted")
	}
	dataset, _ := NewAtomicCloudDataset(4, 1)
	if _, err := dataset.Import(CloudFormatCloudflare, "fixture", []byte("12345"), "", time.Now()); err == nil {
		t.Fatal("oversized import was accepted")
	}
}

func FuzzDatasetParsers(f *testing.F) {
	f.Add([]byte(ouiFixture), []byte(`{"format":"overwatch-cloud-ranges-v1","version":"v1","prefixes":[{"prefix":"10.0.0.0/8","provider":"aws"},{"prefix":"192.168.0.0/16","provider":"azure"},{"prefix":"172.16.0.0/12","provider":"gcp"},{"prefix":"2001:db8::/32","provider":"cloudflare"}]}`))
	f.Add([]byte("bad,header\n"), []byte("{}"))
	f.Fuzz(func(t *testing.T, oui, cloud []byte) {
		if len(oui) > 1<<20 || len(cloud) > 1<<20 {
			return
		}
		_, _ = ParseOUI(bytes.NewReader(oui), 1024)
		_, _, _ = ParseOverwatchCloudRanges(bytes.NewReader(cloud), 1024)
		_, _ = ParseAWSIPRanges(bytes.NewReader(cloud), 1024)
		_, _ = ParseAzureServiceTags(bytes.NewReader(cloud), 1024)
		_, _ = ParseGCPIPRanges(bytes.NewReader(cloud), 1024)
		_, _ = ParseCloudflareIPRanges(bytes.NewReader(cloud), 1024)
	})
}
