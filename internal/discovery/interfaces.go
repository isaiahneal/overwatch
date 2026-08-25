package discovery

import (
	"net"
	"net/netip"
	"sort"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

// NetworkSuggestions reports private IPv4 networks that are actually attached
// to this host. Broad masks are reduced to /24 so one click cannot fan out
// across thousands of hosts.
func NetworkSuggestions(validator *ScopeValidator) []contracts.NetworkSuggestion {
	interfaces, err := net.Interfaces()
	if err != nil {
		return []contracts.NetworkSuggestion{}
	}
	result := make([]contracts.NetworkSuggestion, 0, len(interfaces))
	seen := map[string]bool{}
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 || networkInterface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range addresses {
			prefix, err := netip.ParsePrefix(raw.String())
			if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() {
				continue
			}
			candidate := netip.PrefixFrom(prefix.Addr(), max(prefix.Bits(), 24)).Masked()
			if _, err := validator.ValidatePrefix(candidate.String()); err != nil || seen[candidate.String()] {
				continue
			}
			seen[candidate.String()] = true
			result = append(result, contracts.NetworkSuggestion{Interface: networkInterface.Name, Address: prefix.Addr().String(), CIDR: candidate.String()})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Interface == result[j].Interface {
			return result[i].CIDR < result[j].CIDR
		}
		return result[i].Interface < result[j].Interface
	})
	return result
}
