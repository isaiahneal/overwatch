package enrichment

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ErrDomainIsPublicSuffix reports a valid hostname whose complete name is a
// prevailing public suffix and therefore has no registrable domain.
var ErrDomainIsPublicSuffix = errors.New("domain is itself a public suffix")

// DomainName is a normalized hostname plus its effective registrable domain.
// SuffixICANN distinguishes PSL policy entries from private or unknown suffixes.
type DomainName struct {
	ObservedHostname   string `json:"observed_hostname"`
	NormalizedHostname string `json:"normalized_hostname"`
	// Hostname is retained as a convenient compatibility alias for the
	// normalized hostname.
	Hostname          string `json:"hostname"`
	PublicSuffix      string `json:"public_suffix"`
	RegistrableDomain string `json:"registrable_domain"`
	Subdomain         string `json:"subdomain,omitempty"`
	SuffixICANN       bool   `json:"suffix_icann"`
}

// NormalizeDomain applies IDNA Lookup normalization and the embedded Mozilla
// Public Suffix List. It accepts hostnames, not URLs, IP addresses, or ports.
func NormalizeDomain(raw string) (DomainName, error) {
	return normalizeDomainWithSuffix(raw, publicsuffix.PublicSuffix)
}

// NormalizeDomainWithSuffixes applies the same strict IDNA and DNS validation
// as NormalizeDomain while using an operator-managed Public Suffix List. A nil
// database deliberately falls back to the embedded x/net list.
func NormalizeDomainWithSuffixes(raw string, database *SuffixDatabase) (DomainName, error) {
	if database == nil {
		return NormalizeDomain(raw)
	}
	return normalizeDomainWithSuffix(raw, database.PublicSuffix)
}

func normalizeDomainWithSuffix(raw string, suffixFor func(string) (string, bool)) (DomainName, error) {
	observed := strings.TrimSpace(raw)
	if observed == "" {
		return DomainName{}, errors.New("domain is empty")
	}
	if len(observed) > 1024 || !utf8.ValidString(observed) {
		return DomainName{}, errors.New("observed hostname exceeds the 1024-byte UTF-8 limit")
	}
	for _, character := range observed {
		if character < 0x20 {
			return DomainName{}, errors.New("observed hostname contains control characters")
		}
	}
	raw = strings.TrimSuffix(observed, ".")
	if strings.ContainsAny(raw, "/?#@") || strings.Contains(raw, "://") {
		return DomainName{}, errors.New("domain must not contain a URL, path, query, or user information")
	}
	if _, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		return DomainName{}, errors.New("domain must not be an IP address")
	}
	hostname, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return DomainName{}, fmt.Errorf("normalize domain IDNA: %w", err)
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if len(hostname) == 0 || len(hostname) > 253 {
		return DomainName{}, errors.New("domain must be between 1 and 253 bytes")
	}
	labels := strings.Split(hostname, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return DomainName{}, errors.New("domain contains an invalid label")
		}
	}
	suffix, icann := suffixFor(hostname)
	if suffix == "" {
		return DomainName{}, errors.New("determine registrable domain: public suffix is unavailable")
	}
	suffixLabels := strings.Count(suffix, ".") + 1
	if len(labels) <= suffixLabels {
		return DomainName{
			ObservedHostname:   observed,
			NormalizedHostname: hostname,
			Hostname:           hostname,
			PublicSuffix:       suffix,
			SuffixICANN:        icann,
		}, fmt.Errorf("determine registrable domain: %w: %q", ErrDomainIsPublicSuffix, hostname)
	}
	registrable := strings.Join(labels[len(labels)-suffixLabels-1:], ".")
	subdomain := ""
	if hostname != registrable {
		subdomain = strings.TrimSuffix(hostname, "."+registrable)
	}
	return DomainName{
		ObservedHostname:   observed,
		NormalizedHostname: hostname,
		Hostname:           hostname,
		PublicSuffix:       suffix,
		RegistrableDomain:  registrable,
		Subdomain:          subdomain,
		SuffixICANN:        icann,
	}, nil
}

func RegistrableDomain(raw string) (string, error) {
	domain, err := NormalizeDomain(raw)
	return domain.RegistrableDomain, err
}
