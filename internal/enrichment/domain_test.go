package enrichment

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeDomainUsesPublicSuffixList(t *testing.T) {
	tests := []struct {
		raw, hostname, registrable, suffix, subdomain string
		icann                                         bool
	}{
		{" Api.Example.CO.UK. ", "api.example.co.uk", "example.co.uk", "co.uk", "api", true},
		{"www.bücher.de", "www.xn--bcher-kva.de", "xn--bcher-kva.de", "de", "www", true},
		{"printer.lab-local", "printer.lab-local", "printer.lab-local", "lab-local", "", false},
	}
	for _, test := range tests {
		got, err := NormalizeDomain(test.raw)
		if err != nil {
			t.Fatalf("NormalizeDomain(%q): %v", test.raw, err)
		}
		if got.ObservedHostname != strings.TrimSpace(test.raw) || got.NormalizedHostname != test.hostname || got.Hostname != test.hostname || got.RegistrableDomain != test.registrable || got.PublicSuffix != test.suffix || got.Subdomain != test.subdomain || got.SuffixICANN != test.icann {
			t.Fatalf("NormalizeDomain(%q)=%+v", test.raw, got)
		}
	}
}

func TestNormalizeDomainRejectsNonDomainsAndInvalidLabels(t *testing.T) {
	for _, raw := range []string{"", "localhost", "192.0.2.1", "https://example.com/path", "-bad.example", "bad-.example", "a..example", "bad\n.example", strings.Repeat("a", 1025) + ".example"} {
		if _, err := NormalizeDomain(raw); err == nil {
			t.Fatalf("NormalizeDomain(%q) succeeded", raw)
		}
	}
}

func TestNormalizeDomainIdentifiesHostnameThatIsPublicSuffix(t *testing.T) {
	result, err := NormalizeDomain("CO.UK.")
	if !errors.Is(err, ErrDomainIsPublicSuffix) {
		t.Fatalf("NormalizeDomain public suffix error=%v", err)
	}
	if result.NormalizedHostname != "co.uk" || result.PublicSuffix != "co.uk" || result.RegistrableDomain != "" || result.Subdomain != "" {
		t.Fatalf("NormalizeDomain public suffix result=%+v", result)
	}
}

func FuzzNormalizeDomain(f *testing.F) {
	f.Add("api.example.co.uk")
	f.Add("www.bücher.de")
	f.Add("https://not-a-host.example/path")
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		result, err := NormalizeDomain(raw)
		if err == nil && (len(result.NormalizedHostname) == 0 || len(result.NormalizedHostname) > 253 || result.RegistrableDomain == "") {
			t.Fatalf("invalid normalized result: %+v", result)
		}
	})
}
