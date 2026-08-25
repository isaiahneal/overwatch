package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

const (
	DifferenceNewHost           = "new-host"
	DifferenceMissingHost       = "missing-host"
	DifferenceReturnedHost      = "returned-host"
	DifferenceNewPort           = "new-port"
	DifferenceClosedPort        = "closed-port"
	DifferenceServiceChanged    = "service-changed"
	DifferenceVersionChanged    = "version-changed"
	DifferenceHostnameChanged   = "hostname-changed"
	DifferenceOSEvidenceChanged = "os-evidence-changed"
	DifferenceMACVendorChanged  = "mac-vendor-changed"

	maxDiffHosts            = 4096
	maxDiffAddressesPerHost = 64
	maxDiffHostnamesPerHost = 256
	maxDiffMACsPerHost      = 64
	maxDiffServicesPerHost  = 4096
	maxDiffServices         = 65536
	maxDiffItems            = 32768
	maxDiffScalarInput      = 4096
	maxDiffTotalTextBytes   = 16 << 20
)

var (
	ErrScanDiffInputTooLarge = errors.New("scan diff input exceeds a safety limit")
	ErrScanDiffItemLimit     = errors.New("scan diff item limit exceeded")
)

// ScanDiffOptions contains only caller-provided facts. CalculateScanDiff never
// reads a clock or generates random identifiers, keeping retries reproducible.
type ScanDiffOptions struct {
	ScanID         string
	PreviousScanID string
	ObservedAt     time.Time
	PreviouslySeen map[string]bool
	MaximumItems   int
}

// CalculateScanDiff compares normalized host snapshots. PreviouslySeen marks
// addresses observed before the immediately previous snapshot, allowing a host
// absent from that snapshot to be classified as returned instead of new.
func CalculateScanDiff(previous, current []Host, options ScanDiffOptions) (contracts.ScanDiff, error) {
	result := contracts.ScanDiff{ScanID: options.ScanID, PreviousScanID: options.PreviousScanID, Items: []contracts.ScanDifference{}}
	if len(previous) > maxDiffHosts || len(current) > maxDiffHosts || len(options.PreviouslySeen) > maxDiffHosts {
		return result, ErrScanDiffInputTooLarge
	}
	maximumItems := options.MaximumItems
	if maximumItems == 0 {
		maximumItems = maxDiffItems
	}
	if maximumItems < 1 || maximumItems > maxDiffItems {
		return result, fmt.Errorf("%w: maximum must be between 1 and %d", ErrScanDiffItemLimit, maxDiffItems)
	}
	before, err := normalizeSnapshot(previous)
	if err != nil {
		return result, fmt.Errorf("normalize previous scan: %w", err)
	}
	after, err := normalizeSnapshot(current)
	if err != nil {
		return result, fmt.Errorf("normalize current scan: %w", err)
	}
	seenBefore, err := normalizeSeenAddresses(options.PreviouslySeen)
	if err != nil {
		return result, err
	}
	addresses := sortedAddressUnion(before, after)
	appendDifference := func(kind, address, qualifier, summary string, oldValue, newValue map[string]any) error {
		if len(result.Items) >= maximumItems {
			return fmt.Errorf("%w: maximum %d", ErrScanDiffItemLimit, maximumItems)
		}
		result.Items = append(result.Items, contracts.ScanDifference{
			ID:         scanDifferenceID(options, kind, address, qualifier),
			Type:       kind,
			Address:    address,
			Summary:    summary,
			Before:     nonNilMap(oldValue),
			After:      nonNilMap(newValue),
			ObservedAt: options.ObservedAt,
		})
		return nil
	}
	for _, address := range addresses {
		oldHost, existed := before[address]
		newHost, exists := after[address]
		switch {
		case !existed && exists:
			kind := DifferenceNewHost
			summary := "New host discovered at " + address
			oldValue := map[string]any{}
			if seenBefore[address] {
				kind = DifferenceReturnedHost
				summary = "Host returned at " + address
				oldValue = map[string]any{"status": "missing"}
			}
			if err := appendDifference(kind, address, "host", summary, oldValue, map[string]any{"status": "up"}); err != nil {
				return result, err
			}
			continue
		case existed && !exists:
			if err := appendDifference(DifferenceMissingHost, address, "host", "Host missing at "+address, map[string]any{"status": "up"}, map[string]any{"status": "missing"}); err != nil {
				return result, err
			}
			continue
		case !existed && !exists:
			continue
		}
		if err := appendHostChanges(address, oldHost, newHost, appendDifference); err != nil {
			return result, err
		}
	}
	sort.Slice(result.Items, func(i, j int) bool {
		left, right := result.Items[i], result.Items[j]
		leftAddress := netip.MustParseAddr(left.Address)
		rightAddress := netip.MustParseAddr(right.Address)
		if leftAddress != rightAddress {
			return leftAddress.Less(rightAddress)
		}
		leftRank, rightRank := differenceRank(left.Type), differenceRank(right.Type)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		return left.ID < right.ID
	})
	return result, nil
}

type normalizedHost struct {
	Hostnames []string
	MACs      []string
	Vendor    string
	OS        string
	Services  map[string]normalizedService
}

type normalizedService struct {
	Port      uint16
	Protocol  string
	Name      string
	Product   string
	Version   string
	ExtraInfo string
}

func normalizeSnapshot(hosts []Host) (map[string]normalizedHost, error) {
	result := make(map[string]normalizedHost, len(hosts))
	totalServices := 0
	totalTextBytes := 0
	for index, host := range hosts {
		if host.Status != "" && !strings.EqualFold(host.Status, "up") {
			continue
		}
		if len(host.Addresses) > maxDiffAddressesPerHost || len(host.Hostnames) > maxDiffHostnamesPerHost || len(host.MACAddresses) > maxDiffMACsPerHost || len(host.Services) > maxDiffServicesPerHost {
			return nil, fmt.Errorf("%w at host %d", ErrScanDiffInputTooLarge, index)
		}
		totalServices += len(host.Services)
		if totalServices > maxDiffServices {
			return nil, ErrScanDiffInputTooLarge
		}
		hostTextBytes, err := boundedHostTextBytes(host)
		if err != nil || hostTextBytes > maxDiffTotalTextBytes-totalTextBytes {
			return nil, fmt.Errorf("%w at host %d", ErrScanDiffInputTooLarge, index)
		}
		totalTextBytes += hostTextBytes
		addresses := make([]netip.Addr, 0, len(host.Addresses))
		for _, rawAddress := range host.Addresses {
			address, err := netip.ParseAddr(strings.TrimSpace(rawAddress))
			if err != nil {
				return nil, fmt.Errorf("invalid host address %q: %w", rawAddress, err)
			}
			addresses = append(addresses, address.Unmap())
		}
		if len(addresses) == 0 {
			continue
		}
		sort.Slice(addresses, func(i, j int) bool { return addresses[i].Less(addresses[j]) })
		address := addresses[0].String()
		normalized, err := normalizeHost(host)
		if err != nil {
			return nil, fmt.Errorf("normalize host %s: %w", address, err)
		}
		if existing, ok := result[address]; ok {
			normalized = mergeNormalizedHosts(existing, normalized)
		}
		result[address] = normalized
	}
	return result, nil
}

func normalizeHost(host Host) (normalizedHost, error) {
	result := normalizedHost{
		Hostnames: normalizeTextSet(host.Hostnames, true),
		MACs:      []string{},
		Vendor:    normalizeScalar(host.Vendor, 256),
		OS:        normalizeScalar(host.OS, 512),
		Services:  map[string]normalizedService{},
	}
	for _, rawMAC := range host.MACAddresses {
		mac, err := net.ParseMAC(strings.TrimSpace(rawMAC))
		if err != nil || len(mac) != 6 {
			return normalizedHost{}, fmt.Errorf("invalid MAC address %q", rawMAC)
		}
		result.MACs = append(result.MACs, strings.ToLower(mac.String()))
	}
	result.MACs = sortedUnique(result.MACs)
	for _, service := range host.Services {
		if service.Port == 0 {
			return normalizedHost{}, errors.New("service port must be positive")
		}
		protocol := strings.ToLower(normalizeScalar(service.Protocol, 16))
		if protocol == "" {
			protocol = "unknown"
		}
		normalized := normalizedService{
			Port:      service.Port,
			Protocol:  protocol,
			Name:      normalizeScalar(service.Name, 128),
			Product:   normalizeScalar(service.Product, 256),
			Version:   normalizeScalar(service.Version, 256),
			ExtraInfo: normalizeScalar(service.ExtraInfo, 512),
		}
		key := serviceKey(normalized)
		if existing, ok := result.Services[key]; !ok || serviceSortValue(normalized) < serviceSortValue(existing) {
			result.Services[key] = normalized
		}
	}
	return result, nil
}

func appendHostChanges(address string, before, after normalizedHost, appendDifference func(string, string, string, string, map[string]any, map[string]any) error) error {
	portKeys := make([]string, 0, len(before.Services)+len(after.Services))
	seen := map[string]bool{}
	for key := range before.Services {
		seen[key] = true
		portKeys = append(portKeys, key)
	}
	for key := range after.Services {
		if !seen[key] {
			portKeys = append(portKeys, key)
		}
	}
	sort.Strings(portKeys)
	for _, key := range portKeys {
		oldService, existed := before.Services[key]
		newService, exists := after.Services[key]
		switch {
		case !existed && exists:
			if err := appendDifference(DifferenceNewPort, address, key, fmt.Sprintf("New %s/%d port on %s", newService.Protocol, newService.Port, address), map[string]any{}, serviceMap(newService)); err != nil {
				return err
			}
		case existed && !exists:
			if err := appendDifference(DifferenceClosedPort, address, key, fmt.Sprintf("Closed %s/%d port on %s", oldService.Protocol, oldService.Port, address), serviceMap(oldService), map[string]any{}); err != nil {
				return err
			}
		case existed && exists:
			if oldService.Name != newService.Name || oldService.Product != newService.Product || oldService.ExtraInfo != newService.ExtraInfo {
				if err := appendDifference(DifferenceServiceChanged, address, key, fmt.Sprintf("Service changed on %s/%d at %s", newService.Protocol, newService.Port, address), serviceMap(oldService), serviceMap(newService)); err != nil {
					return err
				}
			}
			if oldService.Version != newService.Version {
				if err := appendDifference(DifferenceVersionChanged, address, key, fmt.Sprintf("Version changed on %s/%d at %s", newService.Protocol, newService.Port, address), map[string]any{"version": oldService.Version}, map[string]any{"version": newService.Version}); err != nil {
					return err
				}
			}
		}
	}
	if !slices.Equal(before.Hostnames, after.Hostnames) {
		if err := appendDifference(DifferenceHostnameChanged, address, "hostnames", "Hostnames changed at "+address, map[string]any{"hostnames": before.Hostnames}, map[string]any{"hostnames": after.Hostnames}); err != nil {
			return err
		}
	}
	if before.OS != after.OS {
		if err := appendDifference(DifferenceOSEvidenceChanged, address, "os", "OS evidence changed at "+address, map[string]any{"os": before.OS}, map[string]any{"os": after.OS}); err != nil {
			return err
		}
	}
	if !slices.Equal(before.MACs, after.MACs) || before.Vendor != after.Vendor {
		beforeEvidence := map[string]any{"mac_addresses": before.MACs, "vendor": before.Vendor}
		afterEvidence := map[string]any{"mac_addresses": after.MACs, "vendor": after.Vendor}
		if err := appendDifference(DifferenceMACVendorChanged, address, "mac-vendor", "MAC or vendor evidence changed at "+address, beforeEvidence, afterEvidence); err != nil {
			return err
		}
	}
	return nil
}

func normalizeSeenAddresses(input map[string]bool) (map[string]bool, error) {
	result := make(map[string]bool, len(input))
	for raw, seen := range input {
		if !seen {
			continue
		}
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid previously seen address %q: %w", raw, err)
		}
		result[address.Unmap().String()] = true
	}
	return result, nil
}

func sortedAddressUnion(before, after map[string]normalizedHost) []string {
	addresses := make([]string, 0, len(before)+len(after))
	seen := map[string]bool{}
	for address := range before {
		seen[address] = true
		addresses = append(addresses, address)
	}
	for address := range after {
		if !seen[address] {
			addresses = append(addresses, address)
		}
	}
	sort.Slice(addresses, func(i, j int) bool {
		return netip.MustParseAddr(addresses[i]).Less(netip.MustParseAddr(addresses[j]))
	})
	return addresses
}

func mergeNormalizedHosts(left, right normalizedHost) normalizedHost {
	result := normalizedHost{
		Hostnames: sortedUnique(append(append([]string(nil), left.Hostnames...), right.Hostnames...)),
		MACs:      sortedUnique(append(append([]string(nil), left.MACs...), right.MACs...)),
		Vendor:    smallestNonEmpty(left.Vendor, right.Vendor),
		OS:        smallestNonEmpty(left.OS, right.OS),
		Services:  make(map[string]normalizedService, len(left.Services)+len(right.Services)),
	}
	for key, service := range left.Services {
		result.Services[key] = service
	}
	for key, service := range right.Services {
		if existing, ok := result.Services[key]; !ok || serviceSortValue(service) < serviceSortValue(existing) {
			result.Services[key] = service
		}
	}
	return result
}

func normalizeTextSet(values []string, hostname bool) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = normalizeScalar(value, 253)
		if hostname {
			value = strings.ToLower(strings.TrimSuffix(value, "."))
		}
		if value != "" {
			result = append(result, value)
		}
	}
	return sortedUnique(result)
}

func normalizeScalar(value string, maximum int) string {
	value = strings.Join(strings.Fields(strings.ToValidUTF8(value, "")), " ")
	return truncateUTF8(value, maximum)
}

func boundedHostTextBytes(host Host) (int, error) {
	total := 0
	add := func(value string, fieldMaximum int) error {
		if len(value) > fieldMaximum || len(value) > maxDiffTotalTextBytes-total {
			return ErrScanDiffInputTooLarge
		}
		total += len(value)
		return nil
	}
	for _, value := range host.Addresses {
		if err := add(value, 128); err != nil {
			return 0, err
		}
	}
	for _, value := range host.Hostnames {
		if err := add(value, 1024); err != nil {
			return 0, err
		}
	}
	for _, value := range host.MACAddresses {
		if err := add(value, 128); err != nil {
			return 0, err
		}
	}
	for _, value := range []string{host.Vendor, host.OS} {
		if err := add(value, maxDiffScalarInput); err != nil {
			return 0, err
		}
	}
	for _, service := range host.Services {
		for _, value := range []string{service.Protocol, service.Name, service.Product, service.Version, service.ExtraInfo} {
			if err := add(value, maxDiffScalarInput); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

func sortedUnique(values []string) []string {
	sort.Strings(values)
	result := values[:0]
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

func smallestNonEmpty(left, right string) string {
	if left == "" {
		return right
	}
	if right == "" || left < right {
		return left
	}
	return right
}

func serviceKey(service normalizedService) string {
	return service.Protocol + "/" + strconv.Itoa(int(service.Port))
}

func serviceSortValue(service normalizedService) string {
	return strings.Join([]string{service.Name, service.Product, service.Version, service.ExtraInfo}, "\x00")
}

func serviceMap(service normalizedService) map[string]any {
	return map[string]any{
		"port":       service.Port,
		"protocol":   service.Protocol,
		"name":       service.Name,
		"product":    service.Product,
		"version":    service.Version,
		"extra_info": service.ExtraInfo,
	}
}

func scanDifferenceID(options ScanDiffOptions, kind, address, qualifier string) string {
	identity := strings.Join([]string{options.ScanID, options.PreviousScanID, options.ObservedAt.UTC().Format(time.RFC3339Nano), kind, address, qualifier}, "\x00")
	digest := sha256.Sum256([]byte(identity))
	return "diff_" + hex.EncodeToString(digest[:12])
}

func nonNilMap(value map[string]any) map[string]any {
	if value == nil {
		return map[string]any{}
	}
	return value
}

func differenceRank(kind string) int {
	order := map[string]int{
		DifferenceNewHost:           0,
		DifferenceReturnedHost:      1,
		DifferenceMissingHost:       2,
		DifferenceNewPort:           3,
		DifferenceClosedPort:        4,
		DifferenceServiceChanged:    5,
		DifferenceVersionChanged:    6,
		DifferenceHostnameChanged:   7,
		DifferenceOSEvidenceChanged: 8,
		DifferenceMACVendorChanged:  9,
	}
	if rank, ok := order[kind]; ok {
		return rank
	}
	return len(order)
}
