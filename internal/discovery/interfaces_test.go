package discovery

import (
	"net/netip"
	"testing"
)

func TestNetworkSuggestionsAreAuthorizedAndBounded(t *testing.T) {
	validator, err := NewScopeValidator([]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	for _, suggestion := range NetworkSuggestions(validator) {
		prefix, err := validator.ValidatePrefix(suggestion.CIDR)
		if err != nil {
			t.Fatalf("suggested unauthorized network %s: %v", suggestion.CIDR, err)
		}
		if prefix.Bits() < 24 {
			t.Fatalf("suggestion is too broad: %s", prefix)
		}
	}
}

func TestDirectlyAttachedIPv4RequiresOneAttachedIPv4Network(t *testing.T) {
	networks := []AttachedIPv4Network{
		{Interface: "en1", Prefix: netip.MustParsePrefix("192.168.10.8/24")},
		{Interface: "en0", Prefix: netip.MustParsePrefix("10.0.0.8/8")},
		{Interface: "en7", Prefix: netip.MustParsePrefix("10.20.0.1/16")},
	}
	tests := []struct {
		name    string
		targets []netip.Addr
		want    string
		ok      bool
	}{
		{name: "most specific", targets: []netip.Addr{netip.MustParseAddr("10.20.1.2"), netip.MustParseAddr("10.20.1.3")}, want: "en7", ok: true},
		{name: "mixed interface", targets: []netip.Addr{netip.MustParseAddr("10.20.1.2"), netip.MustParseAddr("192.168.10.20")}},
		{name: "ipv6", targets: []netip.Addr{netip.MustParseAddr("fd00::1")}},
		{name: "empty"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := directlyAttachedIPv4(test.targets, networks)
			if got != test.want || ok != test.ok {
				t.Fatalf("directlyAttachedIPv4() = (%q, %v), want (%q, %v)", got, ok, test.want, test.ok)
			}
		})
	}
}
