package foundrylab

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestPseudonymizerIsDeterministicDomainSeparatedAndCopiesKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, pseudonymKeyBytes)
	pseudonymizer, err := NewPseudonymizer(key)
	if err != nil {
		t.Fatal(err)
	}
	first, err := pseudonymizer.Token(" Asset ", " asset-01 ")
	if err != nil {
		t.Fatal(err)
	}
	second, err := pseudonymizer.Token("asset", "asset-01")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("same semantic input produced different tokens: %q != %q", first, second)
	}
	assertPrivacyToken(t, first, "asset")

	manual := hmac.New(sha256.New, key)
	_, _ = manual.Write([]byte("asset\x00asset-01"))
	want := "asset:" + hex.EncodeToString(manual.Sum(nil))
	if first != want {
		t.Fatalf("token=%q want=%q", first, want)
	}

	key[0] ^= 0xff
	afterCallerMutation, err := pseudonymizer.Token("asset", "asset-01")
	if err != nil {
		t.Fatal(err)
	}
	if afterCallerMutation != first {
		t.Fatal("mutating the caller's key changed an existing pseudonymizer")
	}

	other, err := NewPseudonymizer(bytes.Repeat([]byte{0x24}, pseudonymKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	withOtherKey, err := other.Token("asset", "asset-01")
	if err != nil {
		t.Fatal(err)
	}
	if withOtherKey == first {
		t.Fatal("different keys produced the same token")
	}
	otherKind, err := pseudonymizer.Token("sensor", "asset-01")
	if err != nil {
		t.Fatal(err)
	}
	if otherKind == first {
		t.Fatal("different semantic kinds produced the same token")
	}
	if strings.Contains(first, "asset-01") {
		t.Fatal("token leaked its source identifier")
	}
}

func TestPseudonymizerNormalizesPrivacyIdentifiers(t *testing.T) {
	pseudonymizer := privacyTestPseudonymizer(t)
	tests := []struct {
		name  string
		kind  string
		left  string
		right string
	}{
		{name: "IPv6", kind: "ip", left: " 2001:0DB8:0:0:0:0:0:1 ", right: "2001:db8::1"},
		{name: "IPv4 mapped IPv6", kind: "ip", left: "::ffff:192.0.2.40", right: "192.0.2.40"},
		{name: "IPv6 zone is not address identity", kind: "ip", left: "fe80::1%en0", right: "fe80::1%en9"},
		{name: "MAC notation", kind: "mac", left: "AA-BB-CC-DD-EE-FF", right: "aa:bb:cc:dd:ee:ff"},
		{name: "hostname DNS case and root dot", kind: "hostname", left: " Living-Room-AppleTV.LOCAL. ", right: "living-room-appletv.local"},
		{name: "domain DNS case and root dot", kind: "domain", left: " API.Example-Sensitive.TEST. ", right: "api.example-sensitive.test"},
		{name: "registrable domain DNS case and root dot", kind: "registrable-domain", left: " Example-Sensitive.TEST. ", right: "example-sensitive.test"},
		{name: "Community ID outer whitespace", kind: "community-id", left: " 1:hO+sN4H+Wv= ", right: "1:hO+sN4H+Wv="},
		{name: "JA4 case", kind: "ja4", left: " T13D1516H2_ABCDEF012345 ", right: "t13d1516h2_abcdef012345"},
		{name: "opaque API ID outer whitespace", kind: "investigation", left: " 83f74200-1181-4ca0-898a-f96bb741ad97 ", right: "83f74200-1181-4ca0-898a-f96bb741ad97"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			left, err := pseudonymizer.Token(test.kind, test.left)
			if err != nil {
				t.Fatal(err)
			}
			right, err := pseudonymizer.Token(test.kind, test.right)
			if err != nil {
				t.Fatal(err)
			}
			if left != right {
				t.Fatalf("normalized tokens differ: %q != %q", left, right)
			}
		})
	}

	communityUpper, err := pseudonymizer.Token("community-id", "1:AbCdEf==")
	if err != nil {
		t.Fatal(err)
	}
	communityLower, err := pseudonymizer.Token("community-id", "1:abcdef==")
	if err != nil {
		t.Fatal(err)
	}
	if communityUpper == communityLower {
		t.Fatal("case-sensitive Community ID payloads were merged")
	}
	opaqueUpper, err := pseudonymizer.Token("asset", "Asset-A")
	if err != nil {
		t.Fatal(err)
	}
	opaqueLower, err := pseudonymizer.Token("asset", "asset-a")
	if err != nil {
		t.Fatal(err)
	}
	if opaqueUpper == opaqueLower {
		t.Fatal("case-sensitive opaque source IDs were merged")
	}
}

func TestPseudonymizerRejectsMalformedInputsWithoutLeakingThem(t *testing.T) {
	for _, size := range []int{0, 1, pseudonymKeyBytes - 1, pseudonymKeyBytes + 1} {
		key := bytes.Repeat([]byte("secret-key-material"), size/19+1)[:size]
		if _, err := NewPseudonymizer(key); err == nil {
			t.Fatalf("accepted %d-byte key", size)
		} else if len(key) >= 8 && strings.Contains(err.Error(), hex.EncodeToString(key)) {
			t.Fatal("key validation error leaked key material")
		}
	}

	pseudonymizer := privacyTestPseudonymizer(t)
	sensitive := "api.example-sensitive.test"
	tests := []struct {
		kind  string
		value string
	}{
		{kind: "", value: sensitive},
		{kind: "bad_kind", value: sensitive},
		{kind: "-asset", value: sensitive},
		{kind: "asset-", value: sensitive},
		{kind: strings.Repeat("a", maximumKindBytes+1), value: sensitive},
		{kind: "ip", value: "999.999.999.999"},
		{kind: "mac", value: "aa:bb:cc:dd:ee"},
		{kind: "mac", value: "00:11:22:33:44:55:66:77"},
		{kind: "hostname", value: "bad..example.test"},
		{kind: "hostname", value: "-bad.example.test"},
		{kind: "domain", value: "https://" + sensitive},
		{kind: "domain", value: "192.0.2.1"},
		{kind: "community-id", value: "1:secret\nsecond-line"},
		{kind: "ja4", value: "short"},
		{kind: "ja4", value: "t13d1516 bad"},
		{kind: "asset", value: ""},
		{kind: "asset", value: "secret\x00value"},
		{kind: "asset", value: strings.Repeat("s", maximumIdentifierBytes+1)},
	}
	for _, test := range tests {
		if _, err := pseudonymizer.Token(test.kind, test.value); err == nil {
			t.Fatalf("accepted malformed kind=%q value length=%d", test.kind, len(test.value))
		} else if strings.Contains(err.Error(), sensitive) || (test.value != "" && strings.Contains(err.Error(), test.value)) {
			t.Fatalf("validation error leaked source input: %q", err)
		}
	}

	var nilPseudonymizer *Pseudonymizer
	if _, err := nilPseudonymizer.Token("asset", sensitive); err == nil {
		t.Fatal("nil pseudonymizer accepted a token request")
	}
	if _, err := nilPseudonymizer.LinkToken("asset-flow", "asset:a", "flow:b"); err == nil {
		t.Fatal("nil pseudonymizer accepted a link request")
	}
	var zeroPseudonymizer Pseudonymizer
	if _, err := zeroPseudonymizer.Token("asset", sensitive); err == nil {
		t.Fatal("zero-value pseudonymizer accepted a token request")
	}
}

func TestLinkTokenIsDeterministicDirectionalAndTupleSafe(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, pseudonymKeyBytes)
	pseudonymizer, err := NewPseudonymizer(key)
	if err != nil {
		t.Fatal(err)
	}
	first, err := pseudonymizer.LinkToken(" Sensor-Observed-Flow ", " sensor:abc ", " flow:def ")
	if err != nil {
		t.Fatal(err)
	}
	second, err := pseudonymizer.LinkToken("sensor-observed-flow", "sensor:abc", "flow:def")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("same link produced different tokens: %q != %q", first, second)
	}
	assertPrivacyToken(t, first, "link")

	manual := hmac.New(sha256.New, key)
	_, _ = manual.Write([]byte("link\x00sensor-observed-flow\x00sensor:abc\x00flow:def"))
	want := "link:" + hex.EncodeToString(manual.Sum(nil))
	if first != want {
		t.Fatalf("link token=%q want=%q", first, want)
	}

	variants := [][3]string{
		{"sensor-observed-flow-v2", "sensor:abc", "flow:def"},
		{"sensor_observed_flow", "sensor:abc", "flow:def"},
		{"sensor-observed-flow", "sensor:other", "flow:def"},
		{"sensor-observed-flow", "sensor:abc", "flow:other"},
		{"sensor-observed-flow", "flow:def", "sensor:abc"},
		{"a", "b\x00c", "d"},
	}
	for _, variant := range variants {
		token, err := pseudonymizer.LinkToken(variant[0], variant[1], variant[2])
		if variant[1] == "b\x00c" {
			if err == nil {
				t.Fatal("link tuple accepted an embedded separator")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if token == first {
			t.Fatalf("different link tuple produced the same token: %+v", variant)
		}
	}

	for _, invalid := range [][3]string{{"", "sensor:abc", "flow:def"}, {"bad link", "sensor:abc", "flow:def"}, {"asset-flow", "", "flow:def"}, {"asset-flow", "asset:abc", ""}} {
		if _, err := pseudonymizer.LinkToken(invalid[0], invalid[1], invalid[2]); err == nil {
			t.Fatalf("accepted invalid link tuple %+v", invalid)
		} else if strings.Contains(err.Error(), strings.Join(invalid[:], "")) {
			t.Fatal("link validation error leaked its source tuple")
		}
	}
}

func assertPrivacyToken(t *testing.T, token, prefix string) {
	t.Helper()
	wantPrefix := prefix + ":"
	if !strings.HasPrefix(token, wantPrefix) {
		t.Fatalf("token %q lacks prefix %q", token, wantPrefix)
	}
	digest := strings.TrimPrefix(token, wantPrefix)
	if len(digest) != sha256.Size*2 || digest != strings.ToLower(digest) {
		t.Fatalf("token digest is not 64 lowercase hexadecimal characters: %q", digest)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		t.Fatalf("token digest is not hexadecimal: %v", err)
	}
}

func privacyTestPseudonymizer(t *testing.T) *Pseudonymizer {
	t.Helper()
	pseudonymizer, err := NewPseudonymizer(bytes.Repeat([]byte{0x5a}, pseudonymKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	return pseudonymizer
}
