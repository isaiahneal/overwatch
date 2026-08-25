package postgres

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestReenrichmentCursorRoundTripsDigestAndFixedBounds(t *testing.T) {
	state := reenrichmentCursor{
		Version: reenrichmentCursorVersion, Digest: strings.Repeat("a", sha256HexLength),
		Phase: "domain", After: "domain-20", FlowUpper: "flow-99",
		DomainUpper: "domain-99", AssetUpper: "asset-99",
	}
	encoded, err := encodeReenrichmentCursor(state)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseReenrichmentCursor(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed, state) {
		t.Fatalf("cursor round-trip=%+v want=%+v", parsed, state)
	}
}

func TestParseReenrichmentCursorIsStrictAndBounded(t *testing.T) {
	valid := reenrichmentCursor{
		Version: reenrichmentCursorVersion, Digest: strings.Repeat("b", sha256HexLength),
		Phase: "flow", FlowUpper: "flow-z", DomainUpper: "domain-z", AssetUpper: "asset-z",
	}
	encoded, err := encodeReenrichmentCursor(valid)
	if err != nil {
		t.Fatal(err)
	}
	unknownField := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"digest":"` + strings.Repeat("b", sha256HexLength) + `","phase":"flow","unknown":true}`))
	for _, cursor := range []string{
		"flow:legacy", " " + encoded, encoded + " ", unknownField,
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":2}`)),
		strings.Repeat("a", maximumReenrichmentCursor+1),
	} {
		if _, err := parseReenrichmentCursor(cursor); !errors.Is(err, ErrInvalidReenrichmentInput) {
			t.Fatalf("cursor %q error=%v", cursor, err)
		}
	}
	invalidBound := valid
	invalidBound.After = "z"
	invalidBound.FlowUpper = "a"
	if _, err := encodeReenrichmentCursor(invalidBound); !errors.Is(err, ErrInvalidReenrichmentInput) {
		t.Fatalf("invalid bound error=%v", err)
	}
}

func TestReliableHistoricalRemoteEndpointUsesProvenanceAndConservativeRoles(t *testing.T) {
	tests := []struct {
		name string
		row  reenrichmentFlow
		want string
		ok   bool
	}{
		{
			name: "persisted global IPv6 provenance wins",
			row:  reenrichmentFlow{initiatorIP: "fd00::10", responderIP: "fd00::20", initiatorInferred: true, enrichmentEndpointIP: "2001:db8::44"},
			want: "2001:db8::44", ok: true,
		},
		{
			name: "reliable outbound global IPv6 responder",
			row:  reenrichmentFlow{direction: "outbound", initiatorIP: "fd00::10", responderIP: "2001:db8::55"},
			want: "2001:db8::55", ok: true,
		},
		{
			name: "reliable inbound global IPv6 initiator",
			row:  reenrichmentFlow{direction: "inbound", initiatorIP: "2001:db8::66", responderIP: "fd00::10"},
			want: "2001:db8::66", ok: true,
		},
		{
			name: "unreliable roles without provenance",
			row:  reenrichmentFlow{direction: "outbound", initiatorIP: "fd00::10", responderIP: "2001:db8::77", initiatorInferred: true},
		},
		{
			name: "east west is not remote",
			row:  reenrichmentFlow{direction: "east-west", initiatorIP: "fd00::10", responderIP: "fd00::20"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := reliableHistoricalRemoteEndpoint(test.row)
			if got != test.want || ok != test.ok {
				t.Fatalf("endpoint=(%q,%t) want=(%q,%t)", got, ok, test.want, test.ok)
			}
		})
	}
}
