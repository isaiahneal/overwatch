package enrichment

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

func TestASNResolverLocalLookupAndUnavailableState(t *testing.T) {
	unavailable, err := OpenASNResolver("", "")
	if err != nil {
		t.Fatal(err)
	}
	missing, err := unavailable.Resolve("1.1.1.1")
	if err != nil || missing.DatabaseAvailable || missing.Found {
		t.Fatalf("missing=%+v err=%v", missing, err)
	}

	resolver := &ASNResolver{source: "fixture ASN", version: "fixture-v1", lookup: func(address netip.Addr, record *asnMMDBRecord) (netip.Prefix, error) {
		if address.String() != "1.1.1.1" {
			return netip.Prefix{}, errors.New("unexpected address")
		}
		record.Number = 13335
		record.Organization = "Cloudflare, Inc."
		return netip.MustParsePrefix("1.1.1.0/24"), nil
	}}
	got, err := resolver.Resolve("1.1.1.1")
	if err != nil || !got.DatabaseAvailable || !got.Found || got.Number != 13335 || got.Organization != "Cloudflare, Inc." || got.NetworkPrefix != "1.1.1.0/24" || got.Source != "fixture ASN" || got.DatasetVersion != "fixture-v1" || got.MatchBasis == "" || got.Confidence != 0.95 {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	local, err := resolver.Resolve("192.168.1.1")
	if err != nil || local.Found || !local.DatabaseAvailable {
		t.Fatalf("local=%+v err=%v", local, err)
	}
}

func TestASNResolverRejectsInvalidAndUnboundedRecords(t *testing.T) {
	resolver := &ASNResolver{source: "fixture", lookup: func(_ netip.Addr, record *asnMMDBRecord) (netip.Prefix, error) {
		record.Number = 64500
		record.Organization = strings.Repeat("x", 513)
		return netip.MustParsePrefix("203.0.113.0/24"), nil
	}}
	if _, err := resolver.Resolve("not-an-ip"); err == nil {
		t.Fatal("invalid IP was accepted")
	}
	if _, err := resolver.Resolve("203.0.113.1"); err == nil {
		t.Fatal("oversized ASN organization was accepted")
	}
}

func FuzzASNMMDBParser(f *testing.F) {
	f.Add([]byte("not-a-maxmind-database"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			return
		}
		reader, err := maxminddb.OpenBytes(raw, maxminddb.DisableStringCache())
		if err != nil {
			return
		}
		defer func() {
			if err := reader.Close(); err != nil {
				t.Fatalf("close fuzz MMDB reader: %v", err)
			}
		}()
		count := 0
		for result := range reader.Networks(maxminddb.SkipEmptyValues()) {
			if result.Err() != nil {
				return
			}
			var record asnMMDBRecord
			_ = result.Decode(&record)
			count++
			if count >= 1024 {
				return
			}
		}
	})
}
