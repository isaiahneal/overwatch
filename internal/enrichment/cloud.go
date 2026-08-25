package enrichment

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
)

const (
	DefaultMaxCloudPrefixes  = 250_000
	maximumCloudDatasetBytes = 32 << 20
	CloudRangesFormatV1      = "overwatch-cloud-ranges-v1"
)

type CloudFormat string

const (
	CloudFormatAWS        CloudFormat = "aws"
	CloudFormatAzure      CloudFormat = "azure"
	CloudFormatGCP        CloudFormat = "gcp"
	CloudFormatCloudflare CloudFormat = "cloudflare"
)

type CloudPrefix struct {
	Prefix   netip.Prefix `json:"prefix"`
	Provider string       `json:"provider"`
	Service  string       `json:"service,omitempty"`
	Region   string       `json:"region,omitempty"`
}

type CloudMatch struct {
	CloudPrefix
	Found bool `json:"found"`
}

type CloudMatcher struct {
	entries []CloudPrefix
}

// ParseOverwatchCloudRanges parses the validated, combined local interchange
// format used by the dataset CLI. Requiring all supported providers prevents a
// partial download from silently replacing a complete last-known-good file.
func ParseOverwatchCloudRanges(reader io.Reader, maximumEntries int) ([]CloudPrefix, string, error) {
	if err := validateCloudEntryLimit(maximumEntries); err != nil {
		return nil, "", err
	}
	raw, err := readBounded(reader, maximumCloudDatasetBytes)
	if err != nil {
		return nil, "", err
	}
	var document struct {
		Format   string `json:"format"`
		Version  string `json:"version"`
		Prefixes []struct {
			Prefix   string `json:"prefix"`
			Provider string `json:"provider"`
			Service  string `json:"service,omitempty"`
			Region   string `json:"region,omitempty"`
		} `json:"prefixes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return nil, "", fmt.Errorf("decode %s JSON: %w", CloudRangesFormatV1, err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return nil, "", errors.New("cloud dataset contains trailing JSON values")
	}
	if document.Format != CloudRangesFormatV1 {
		return nil, "", fmt.Errorf("cloud dataset format must be %q", CloudRangesFormatV1)
	}
	document.Version = strings.TrimSpace(document.Version)
	if len(document.Version) > 256 {
		return nil, "", errors.New("cloud dataset version exceeds 256 bytes")
	}
	if len(document.Prefixes) == 0 || len(document.Prefixes) > maximumEntries {
		return nil, "", fmt.Errorf("cloud dataset must contain between 1 and %d prefixes", maximumEntries)
	}
	entries := make([]CloudPrefix, 0, len(document.Prefixes))
	providers := make(map[string]bool, 4)
	for index, item := range document.Prefixes {
		prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(item.Prefix))
		if parseErr != nil {
			return nil, "", fmt.Errorf("cloud prefix %d: %w", index, parseErr)
		}
		provider := strings.ToLower(strings.TrimSpace(item.Provider))
		switch provider {
		case "aws", "azure", "gcp", "cloudflare":
		default:
			return nil, "", fmt.Errorf("cloud prefix %d has unsupported provider %q", index, provider)
		}
		if len(strings.TrimSpace(item.Service)) > 128 || len(strings.TrimSpace(item.Region)) > 128 {
			return nil, "", fmt.Errorf("cloud prefix %d service or region exceeds 128 bytes", index)
		}
		providers[provider] = true
		entries = append(entries, CloudPrefix{Prefix: prefix.Masked(), Provider: provider, Service: item.Service, Region: item.Region})
	}
	for _, required := range []string{"aws", "azure", "gcp", "cloudflare"} {
		if !providers[required] {
			return nil, "", fmt.Errorf("cloud dataset is missing required provider %s", required)
		}
	}
	validated, err := validateCloudPrefixes(entries, maximumEntries)
	if err != nil {
		return nil, "", err
	}
	version := document.Version
	if version == "" {
		version = CloudRangesFormatV1
	}
	return validated, version, nil
}

func ParseCloudPrefixes(format CloudFormat, reader io.Reader, maximumEntries int) ([]CloudPrefix, error) {
	switch format {
	case CloudFormatAWS:
		return ParseAWSIPRanges(reader, maximumEntries)
	case CloudFormatAzure:
		return ParseAzureServiceTags(reader, maximumEntries)
	case CloudFormatGCP:
		return ParseGCPIPRanges(reader, maximumEntries)
	case CloudFormatCloudflare:
		return ParseCloudflareIPRanges(reader, maximumEntries)
	default:
		return nil, fmt.Errorf("unsupported cloud prefix format %q", format)
	}
}

func ParseAWSIPRanges(reader io.Reader, maximumEntries int) ([]CloudPrefix, error) {
	var document struct {
		Prefixes []struct {
			Prefix  string `json:"ip_prefix"`
			Region  string `json:"region"`
			Service string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			Prefix  string `json:"ipv6_prefix"`
			Region  string `json:"region"`
			Service string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := decodeBoundedCloudJSON(reader, &document); err != nil {
		return nil, fmt.Errorf("decode AWS IP ranges: %w", err)
	}
	entries := make([]CloudPrefix, 0, len(document.Prefixes)+len(document.IPv6Prefixes))
	for _, item := range document.Prefixes {
		entries = append(entries, CloudPrefix{Prefix: mustCloudPrefix(item.Prefix), Provider: "aws", Service: item.Service, Region: item.Region})
	}
	for _, item := range document.IPv6Prefixes {
		entries = append(entries, CloudPrefix{Prefix: mustCloudPrefix(item.Prefix), Provider: "aws", Service: item.Service, Region: item.Region})
	}
	return validateCloudPrefixes(entries, maximumEntries)
}

func ParseAzureServiceTags(reader io.Reader, maximumEntries int) ([]CloudPrefix, error) {
	var document struct {
		Values []struct {
			Name       string `json:"name"`
			Properties struct {
				Region          string   `json:"region"`
				SystemService   string   `json:"systemService"`
				AddressPrefixes []string `json:"addressPrefixes"`
			} `json:"properties"`
		} `json:"values"`
	}
	if err := decodeBoundedCloudJSON(reader, &document); err != nil {
		return nil, fmt.Errorf("decode Azure service tags: %w", err)
	}
	entries := make([]CloudPrefix, 0)
	for _, value := range document.Values {
		service := strings.TrimSpace(value.Properties.SystemService)
		if service == "" {
			service = strings.TrimSpace(value.Name)
		}
		for _, rawPrefix := range value.Properties.AddressPrefixes {
			entries = append(entries, CloudPrefix{Prefix: mustCloudPrefix(rawPrefix), Provider: "azure", Service: service, Region: value.Properties.Region})
		}
	}
	return validateCloudPrefixes(entries, maximumEntries)
}

func ParseGCPIPRanges(reader io.Reader, maximumEntries int) ([]CloudPrefix, error) {
	var document struct {
		Prefixes []struct {
			IPv4Prefix string `json:"ipv4Prefix"`
			IPv6Prefix string `json:"ipv6Prefix"`
			Service    string `json:"service"`
			Scope      string `json:"scope"`
		} `json:"prefixes"`
	}
	if err := decodeBoundedCloudJSON(reader, &document); err != nil {
		return nil, fmt.Errorf("decode GCP IP ranges: %w", err)
	}
	entries := make([]CloudPrefix, 0, len(document.Prefixes))
	for _, item := range document.Prefixes {
		rawPrefix := item.IPv4Prefix
		if rawPrefix == "" {
			rawPrefix = item.IPv6Prefix
		}
		entries = append(entries, CloudPrefix{Prefix: mustCloudPrefix(rawPrefix), Provider: "gcp", Service: item.Service, Region: item.Scope})
	}
	return validateCloudPrefixes(entries, maximumEntries)
}

func ParseCloudflareIPRanges(reader io.Reader, maximumEntries int) ([]CloudPrefix, error) {
	if err := validateCloudEntryLimit(maximumEntries); err != nil {
		return nil, err
	}
	raw, err := readBounded(reader, maximumCloudDatasetBytes)
	if err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), 64<<10)
	entries := make([]CloudPrefix, 0)
	for line := 1; scanner.Scan(); line++ {
		value := strings.TrimSpace(scanner.Text())
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		if len(entries) >= maximumEntries {
			return nil, fmt.Errorf("cloud prefix dataset exceeds %d entries", maximumEntries)
		}
		prefix, parseErr := netip.ParsePrefix(value)
		if parseErr != nil {
			return nil, fmt.Errorf("Cloudflare prefix line %d: %w", line, parseErr)
		}
		entries = append(entries, CloudPrefix{Prefix: prefix.Masked(), Provider: "cloudflare", Service: "edge", Region: "global"})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan Cloudflare prefixes: %w", err)
	}
	return validateCloudPrefixes(entries, maximumEntries)
}

func NewCloudMatcher(entries []CloudPrefix, maximumEntries int) (*CloudMatcher, error) {
	validated, err := validateCloudPrefixes(append([]CloudPrefix(nil), entries...), maximumEntries)
	if err != nil {
		return nil, err
	}
	return &CloudMatcher{entries: validated}, nil
}

func (matcher *CloudMatcher) Len() int {
	if matcher == nil {
		return 0
	}
	return len(matcher.entries)
}

func (matcher *CloudMatcher) Match(raw string) (CloudMatch, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return CloudMatch{}, fmt.Errorf("parse cloud address: %w", err)
	}
	if matcher == nil {
		return CloudMatch{}, nil
	}
	for _, entry := range matcher.entries {
		if entry.Prefix.Contains(address) {
			return CloudMatch{CloudPrefix: entry, Found: true}, nil
		}
	}
	return CloudMatch{}, nil
}

func validateCloudPrefixes(entries []CloudPrefix, maximumEntries int) ([]CloudPrefix, error) {
	if err := validateCloudEntryLimit(maximumEntries); err != nil {
		return nil, err
	}
	if len(entries) > maximumEntries {
		return nil, fmt.Errorf("cloud prefix dataset exceeds %d entries", maximumEntries)
	}
	seen := make(map[string]bool, len(entries))
	result := make([]CloudPrefix, 0, len(entries))
	for index := range entries {
		entry := entries[index]
		if !entry.Prefix.IsValid() {
			return nil, fmt.Errorf("cloud prefix %d is invalid", index)
		}
		entry.Prefix = entry.Prefix.Masked()
		entry.Provider = strings.ToLower(strings.TrimSpace(entry.Provider))
		entry.Service = strings.TrimSpace(entry.Service)
		entry.Region = strings.TrimSpace(entry.Region)
		if entry.Provider == "" || len(entry.Provider) > 64 || len(entry.Service) > 256 || len(entry.Region) > 256 {
			return nil, fmt.Errorf("cloud prefix %d has invalid bounded metadata", index)
		}
		identity := entry.Prefix.String() + "|" + entry.Provider + "|" + entry.Service + "|" + entry.Region
		if seen[identity] {
			continue
		}
		seen[identity] = true
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Prefix.Bits() != result[j].Prefix.Bits() {
			return result[i].Prefix.Bits() > result[j].Prefix.Bits()
		}
		if result[i].Prefix.Addr() != result[j].Prefix.Addr() {
			return result[i].Prefix.Addr().Less(result[j].Prefix.Addr())
		}
		if result[i].Provider != result[j].Provider {
			return result[i].Provider < result[j].Provider
		}
		if result[i].Service != result[j].Service {
			return result[i].Service < result[j].Service
		}
		return result[i].Region < result[j].Region
	})
	return result, nil
}

func validateCloudEntryLimit(maximumEntries int) error {
	if maximumEntries <= 0 || maximumEntries > DefaultMaxCloudPrefixes {
		return fmt.Errorf("cloud prefix limit must be between 1 and %d", DefaultMaxCloudPrefixes)
	}
	return nil
}

func decodeBoundedCloudJSON(reader io.Reader, target any) error {
	raw, err := readBounded(reader, maximumCloudDatasetBytes)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("cloud dataset contains trailing JSON values")
	}
	return nil
}

func readBounded(reader io.Reader, maximum int) ([]byte, error) {
	if maximum <= 0 {
		return nil, errors.New("dataset byte limit must be positive")
	}
	raw, err := io.ReadAll(io.LimitReader(reader, int64(maximum)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maximum {
		return nil, fmt.Errorf("dataset exceeds %d bytes", maximum)
	}
	return raw, nil
}

// mustCloudPrefix preserves precise parse errors until the shared validation
// pass without panicking; an invalid zero prefix is rejected there.
func mustCloudPrefix(raw string) netip.Prefix {
	prefix, _ := netip.ParsePrefix(strings.TrimSpace(raw))
	return prefix.Masked()
}
