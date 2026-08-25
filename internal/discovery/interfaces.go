package discovery

import (
	"net"
	"net/netip"
	"sort"

	"github.com/isaiahneal/overwatch/pkg/contracts"
)

// AttachedIPv4Network is an IPv4 prefix configured on an active, non-loopback
// interface. It is deliberately small so scanner backends can decide whether
// link-layer discovery is appropriate without accepting interface names from a
// request.
type AttachedIPv4Network struct {
	Interface string
	Prefix    netip.Prefix
}

// AttachedIPv4Networks returns a stable snapshot of the IPv4 networks that are
// directly attached to this host.
func AttachedIPv4Networks() []AttachedIPv4Network {
	interfaces, err := net.Interfaces()
	if err != nil {
		return []AttachedIPv4Network{}
	}
	result := make([]AttachedIPv4Network, 0, len(interfaces))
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
			if err != nil || !prefix.Addr().Is4() {
				continue
			}
			result = append(result, AttachedIPv4Network{Interface: networkInterface.Name, Prefix: prefix.Masked()})
		}
	}
	sortAttachedIPv4Networks(result)
	return result
}

// DirectlyAttachedIPv4 reports the operating-system interface that can reach
// every target without a router. Mixed-interface and non-IPv4 target sets are
// rejected.
func DirectlyAttachedIPv4(targets []netip.Addr) (string, bool) {
	return directlyAttachedIPv4(targets, AttachedIPv4Networks())
}

func directlyAttachedIPv4(targets []netip.Addr, networks []AttachedIPv4Network) (string, bool) {
	if len(targets) == 0 {
		return "", false
	}
	ordered := append([]AttachedIPv4Network(nil), networks...)
	sortAttachedIPv4Networks(ordered)
	for _, network := range ordered {
		if network.Interface == "" || !network.Prefix.IsValid() || !network.Prefix.Addr().Is4() {
			continue
		}
		attached := true
		for _, target := range targets {
			if !target.IsValid() || !target.Is4() || !network.Prefix.Contains(target) {
				attached = false
				break
			}
		}
		if attached {
			return network.Interface, true
		}
	}
	return "", false
}

func sortAttachedIPv4Networks(networks []AttachedIPv4Network) {
	sort.Slice(networks, func(i, j int) bool {
		if networks[i].Prefix.Bits() != networks[j].Prefix.Bits() {
			return networks[i].Prefix.Bits() > networks[j].Prefix.Bits()
		}
		if networks[i].Interface != networks[j].Interface {
			return networks[i].Interface < networks[j].Interface
		}
		return networks[i].Prefix.String() < networks[j].Prefix.String()
	})
}

// NetworkSuggestions reports private IPv4 networks that are actually attached
// to this host. Broad masks are reduced to /24 so one click cannot fan out
// across thousands of hosts.
func NetworkSuggestions(validator *ScopeValidator) []contracts.NetworkSuggestion {
	if validator == nil {
		return []contracts.NetworkSuggestion{}
	}
	networks := AttachedIPv4Networks()
	result := make([]contracts.NetworkSuggestion, 0, len(networks))
	seen := map[string]bool{}
	for _, network := range networks {
		if !network.Prefix.Addr().IsPrivate() {
			continue
		}
		candidate := netip.PrefixFrom(network.Prefix.Addr(), max(network.Prefix.Bits(), 24)).Masked()
		if _, err := validator.ValidatePrefix(candidate.String()); err != nil || seen[candidate.String()] {
			continue
		}
		seen[candidate.String()] = true
		result = append(result, contracts.NetworkSuggestion{Interface: network.Interface, Address: network.Prefix.Addr().String(), CIDR: candidate.String()})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Interface == result[j].Interface {
			return result[i].CIDR < result[j].CIDR
		}
		return result[i].Interface < result[j].Interface
	})
	return result
}
