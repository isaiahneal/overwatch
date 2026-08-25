package enrichment

import (
	"errors"
	"strings"
	"testing"
)

func TestManagedPublicSuffixNormalWildcardExceptionAndIDNA(t *testing.T) {
	database, err := ParsePublicSuffixList(strings.NewReader("// fixture\ncom\nco.uk\n*.ck\n!www.ck\n公司.cn\n"), 16)
	if err != nil {
		t.Fatal(err)
	}
	if database.Len() != 5 {
		t.Fatalf("rules=%d want=5", database.Len())
	}
	tests := []struct {
		raw, suffix, registrable, subdomain string
	}{
		{"a.b.example.com", "com", "example.com", "a.b"},
		{"api.example.co.uk", "co.uk", "example.co.uk", "api"},
		{"a.b.ck", "b.ck", "a.b.ck", ""},
		{"a.www.ck", "ck", "www.ck", "a"},
		{"服务.公司.cn", "xn--55qx5d.cn", "xn--zfr188b.xn--55qx5d.cn", ""},
	}
	for _, test := range tests {
		got, err := NormalizeDomainWithSuffixes(test.raw, database)
		if err != nil {
			t.Fatalf("normalize %q: %v", test.raw, err)
		}
		if got.PublicSuffix != test.suffix || got.RegistrableDomain != test.registrable || got.Subdomain != test.subdomain {
			t.Fatalf("normalize %q=%+v", test.raw, got)
		}
	}
}

func TestManagedPublicSuffixRejectsInvalidOrUnboundedInput(t *testing.T) {
	for _, fixture := range []string{"", "com\ncom\n", "*.foo\n*.foo\n", "bad rule\n", "!\n"} {
		if _, err := ParsePublicSuffixList(strings.NewReader(fixture), 4); err == nil {
			t.Fatalf("accepted invalid fixture %q", fixture)
		}
	}
	if _, err := ParsePublicSuffixList(strings.NewReader("com\nnet\n"), 1); err == nil {
		t.Fatal("accepted rule set beyond configured maximum")
	}
}

func TestManagedPublicSuffixIdentifiesExactAndWildcardSuffixHostnames(t *testing.T) {
	database, err := ParsePublicSuffixList(strings.NewReader("com\n*.shared.test\n"), 4)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		domain, suffix string
	}{
		{domain: "com", suffix: "com"},
		{domain: "edge.shared.test", suffix: "edge.shared.test"},
	} {
		result, normalizeErr := NormalizeDomainWithSuffixes(test.domain, database)
		if !errors.Is(normalizeErr, ErrDomainIsPublicSuffix) {
			t.Fatalf("normalize %q error=%v", test.domain, normalizeErr)
		}
		if result.PublicSuffix != test.suffix || result.RegistrableDomain != "" || result.Subdomain != "" {
			t.Fatalf("normalize %q=%+v", test.domain, result)
		}
	}
}
