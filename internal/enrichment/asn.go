package enrichment

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

type ASN struct {
	Number            uint32  `json:"number"`
	Organization      string  `json:"organization,omitempty"`
	NetworkPrefix     string  `json:"network_prefix,omitempty"`
	Source            string  `json:"source,omitempty"`
	DatasetVersion    string  `json:"dataset_version,omitempty"`
	MatchBasis        string  `json:"match_basis,omitempty"`
	Confidence        float64 `json:"confidence,omitempty"`
	DatabaseAvailable bool    `json:"database_available"`
	Found             bool    `json:"found"`
}

type asnMMDBRecord struct {
	Number       uint32 `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

type ASNResolver struct {
	reader  *maxminddb.Reader
	source  string
	version string
	lookup  func(netip.Addr, *asnMMDBRecord) (netip.Prefix, error)
}

// OpenASNResolver opens a local MaxMind-compatible ASN database. A missing or
// empty path is a supported unavailable state so runtime lookup never falls
// back to a hosted service.
func OpenASNResolver(path, source string) (*ASNResolver, error) {
	resolver, err := newASNResolver(source)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return resolver, nil
	}
	reader, err := maxminddb.Open(path)
	if os.IsNotExist(err) {
		return resolver, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open ASN database: %w", err)
	}
	resolver.configureReader(reader)
	return resolver, nil
}

// OpenASNResolverBytes parses the same immutable bytes that the caller hashed.
// maxminddb.Reader retains the slice until Close, so a later path replacement
// cannot change the active resolver or its content-bound generation digest.
func OpenASNResolverBytes(raw []byte, source string) (*ASNResolver, error) {
	resolver, err := newASNResolver(source)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return resolver, nil
	}
	reader, err := maxminddb.OpenBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("open ASN database snapshot: %w", err)
	}
	resolver.configureReader(reader)
	return resolver, nil
}

func newASNResolver(source string) (*ASNResolver, error) {
	resolver := &ASNResolver{source: strings.TrimSpace(source)}
	if resolver.source == "" {
		resolver.source = "Local ASN database"
	} else if len(resolver.source) > 512 {
		return nil, errors.New("ASN source exceeds 512 bytes")
	}
	return resolver, nil
}

func (resolver *ASNResolver) configureReader(reader *maxminddb.Reader) {
	resolver.reader = reader
	resolver.version = strings.TrimSpace(reader.Metadata.DatabaseType)
	if reader.Metadata.BuildEpoch != 0 {
		resolver.version += "@" + reader.Metadata.BuildTime().UTC().Format("2006-01-02T15:04:05Z")
	}
	resolver.lookup = func(address netip.Addr, record *asnMMDBRecord) (netip.Prefix, error) {
		result := reader.Lookup(address)
		if err := result.Err(); err != nil {
			return netip.Prefix{}, err
		}
		if !result.Found() {
			return netip.Prefix{}, nil
		}
		if err := result.Decode(record); err != nil {
			return netip.Prefix{}, err
		}
		return result.Prefix().Masked(), nil
	}
}

func (resolver *ASNResolver) Close() error {
	if resolver == nil || resolver.reader == nil {
		return nil
	}
	return resolver.reader.Close()
}

func (resolver *ASNResolver) Resolve(raw string) (ASN, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return ASN{}, fmt.Errorf("parse ASN address: %w", err)
	}
	available := resolver != nil && resolver.lookup != nil
	result := ASN{DatabaseAvailable: available}
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return result, nil
	}
	if !available {
		return result, nil
	}
	var record asnMMDBRecord
	prefix, err := resolver.lookup(address, &record)
	if err != nil {
		return result, fmt.Errorf("lookup ASN: %w", err)
	}
	record.Organization = strings.TrimSpace(record.Organization)
	if len(record.Organization) > 512 {
		return result, errors.New("ASN organization exceeds 512 bytes")
	}
	if record.Number == 0 {
		return result, nil
	}
	result.Number = record.Number
	result.Organization = record.Organization
	if prefix.IsValid() {
		result.NetworkPrefix = prefix.String()
	}
	result.Source = resolver.source
	result.DatasetVersion = resolver.version
	result.MatchBasis = "local MaxMind longest-prefix match"
	result.Confidence = 0.95
	result.Found = true
	return result, nil
}
