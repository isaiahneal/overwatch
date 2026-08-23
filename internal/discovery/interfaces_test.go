package discovery

import "testing"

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
