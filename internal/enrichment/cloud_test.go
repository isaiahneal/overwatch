package enrichment

import (
	"strings"
	"testing"
)

func TestCloudDatasetParsersAndMatcher(t *testing.T) {
	fixtures := map[CloudFormat]string{
		CloudFormatAWS:        `{"prefixes":[{"ip_prefix":"203.0.113.0/24","region":"us-east-1","service":"EC2"}],"ipv6_prefixes":[{"ipv6_prefix":"2001:db8:1::/48","region":"us-east-1","service":"EC2"}]}`,
		CloudFormatAzure:      `{"values":[{"name":"AzureCloud.eastus","properties":{"region":"eastus","systemService":"AzureCloud","addressPrefixes":["198.51.100.0/24","2001:db8:2::/48"]}}]}`,
		CloudFormatGCP:        `{"prefixes":[{"ipv4Prefix":"192.0.2.0/24","service":"Google Cloud","scope":"us-east1"},{"ipv6Prefix":"2001:db8:3::/48","service":"Google Cloud","scope":"global"}]}`,
		CloudFormatCloudflare: "# v4 and v6\n203.0.114.0/24\n2001:db8:4::/48\n",
	}
	var all []CloudPrefix
	for format, fixture := range fixtures {
		entries, err := ParseCloudPrefixes(format, strings.NewReader(fixture), 10)
		if err != nil || len(entries) != 2 {
			t.Fatalf("format=%s entries=%#v err=%v", format, entries, err)
		}
		all = append(all, entries...)
	}
	// A more-specific prefix must win deterministically over the AWS /24.
	all = append(all, CloudPrefix{Prefix: mustCloudPrefix("203.0.113.128/25"), Provider: "cloudflare", Service: "edge", Region: "global"})
	matcher, err := NewCloudMatcher(all, 20)
	if err != nil {
		t.Fatal(err)
	}
	match, err := matcher.Match("203.0.113.200")
	if err != nil || !match.Found || match.Provider != "cloudflare" || match.Prefix.Bits() != 25 {
		t.Fatalf("match=%+v err=%v", match, err)
	}
	ipv6, err := matcher.Match("2001:db8:3::42")
	if err != nil || !ipv6.Found || ipv6.Provider != "gcp" {
		t.Fatalf("ipv6=%+v err=%v", ipv6, err)
	}
}

func TestCloudDatasetParsersAreStrictAndBounded(t *testing.T) {
	aws := `{"prefixes":[{"ip_prefix":"203.0.113.0/24","region":"x","service":"x"},{"ip_prefix":"198.51.100.0/24","region":"x","service":"x"}]}`
	if _, err := ParseAWSIPRanges(strings.NewReader(aws), 1); err == nil {
		t.Fatal("AWS prefix limit was not enforced")
	}
	if _, err := ParseAzureServiceTags(strings.NewReader(`{"values":[]} {"trailing":true}`), 10); err == nil {
		t.Fatal("trailing Azure JSON was accepted")
	}
	if _, err := ParseGCPIPRanges(strings.NewReader(`{"prefixes":[{"ipv4Prefix":"not-a-prefix"}]}`), 10); err == nil {
		t.Fatal("invalid GCP prefix was accepted")
	}
	if _, err := ParseCloudflareIPRanges(strings.NewReader("not-a-prefix\n"), 10); err == nil {
		t.Fatal("invalid Cloudflare prefix was accepted")
	}
	matcher, _ := NewCloudMatcher(nil, 10)
	if _, err := matcher.Match("not-an-ip"); err == nil {
		t.Fatal("invalid match address was accepted")
	}
}
