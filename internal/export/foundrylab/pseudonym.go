package foundrylab

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	pseudonymKeyBytes       = 32
	maximumKindBytes        = 64
	maximumIdentifierBytes  = 1024
	maximumCommunityIDBytes = 192
	maximumJA4Bytes         = 192
)

var (
	errInvalidPseudonymKey   = errors.New("pseudonym key must contain exactly 32 bytes")
	errInvalidPseudonymKind  = errors.New("pseudonym kind is invalid")
	errInvalidPseudonymValue = errors.New("pseudonym source value is invalid")
	errInvalidLink           = errors.New("pseudonym link identity is invalid")
)

// Pseudonymizer produces stable, opaque identifiers for the strict Foundry
// Lab export boundary. The key is copied at construction so callers cannot
// change the identity namespace by mutating their input slice.
type Pseudonymizer struct {
	key         [pseudonymKeyBytes]byte
	initialized bool
}

// NewPseudonymizer constructs a pseudonymizer from exactly 256 bits of key
// material. It deliberately accepts deterministic test keys; GenerateKey is
// the production source of cryptographically random keys.
func NewPseudonymizer(key []byte) (*Pseudonymizer, error) {
	if len(key) != pseudonymKeyBytes {
		return nil, errInvalidPseudonymKey
	}
	result := &Pseudonymizer{}
	copy(result.key[:], key)
	result.initialized = true
	return result, nil
}

func (p *Pseudonymizer) clear() {
	if p == nil {
		return
	}
	clear(p.key[:])
	p.initialized = false
}

// Token returns kind:<lowercase SHA-256 hex>. Both the HMAC input and output
// are domain-separated by the normalized semantic kind.
func (p *Pseudonymizer) Token(kind, value string) (string, error) {
	if p == nil || !p.initialized {
		return "", errInvalidPseudonymKey
	}
	normalizedKind, err := normalizePseudonymKind(kind)
	if err != nil {
		return "", err
	}
	normalizedValue, err := normalizePseudonymValue(normalizedKind, value)
	if err != nil {
		return "", err
	}
	return normalizedKind + ":" + p.digest(normalizedKind, normalizedValue), nil
}

// LinkToken returns a deterministic directional link identifier. Link type,
// source, and target are separated with NUL bytes so no concatenation of one
// tuple can alias another. Reversing the endpoints intentionally changes the
// token because every exported relationship has directional semantics.
func (p *Pseudonymizer) LinkToken(linkType, sourceID, targetID string) (string, error) {
	if p == nil || !p.initialized {
		return "", errInvalidPseudonymKey
	}
	normalizedType, err := normalizeLinkType(linkType)
	if err != nil {
		return "", errInvalidLink
	}
	normalizedSource, err := normalizeOpaqueIdentifier(sourceID, maximumIdentifierBytes)
	if err != nil {
		return "", errInvalidLink
	}
	normalizedTarget, err := normalizeOpaqueIdentifier(targetID, maximumIdentifierBytes)
	if err != nil {
		return "", errInvalidLink
	}
	value := normalizedType + "\x00" + normalizedSource + "\x00" + normalizedTarget
	return "link:" + p.digest("link", value), nil
}

func (p *Pseudonymizer) digest(kind, normalizedValue string) string {
	mac := hmac.New(sha256.New, p.key[:])
	_, _ = mac.Write([]byte(kind))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(normalizedValue))
	return hex.EncodeToString(mac.Sum(nil))
}

func normalizePseudonymKind(raw string) (string, error) {
	kind := strings.ToLower(strings.TrimSpace(raw))
	if len(kind) == 0 || len(kind) > maximumKindBytes {
		return "", errInvalidPseudonymKind
	}
	for index, character := range []byte(kind) {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') {
			continue
		}
		if character != '-' || index == 0 || index == len(kind)-1 {
			return "", errInvalidPseudonymKind
		}
	}
	return kind, nil
}

func normalizeLinkType(raw string) (string, error) {
	linkType := strings.ToLower(strings.TrimSpace(raw))
	if len(linkType) == 0 || len(linkType) > maximumKindBytes {
		return "", errInvalidLink
	}
	for index, character := range []byte(linkType) {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') {
			continue
		}
		if (character != '-' && character != '_') || index == 0 || index == len(linkType)-1 {
			return "", errInvalidLink
		}
	}
	return linkType, nil
}

func normalizePseudonymValue(kind, raw string) (string, error) {
	switch kind {
	case "ip":
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return "", errInvalidPseudonymValue
		}
		if address.Zone() != "" {
			address = address.WithZone("")
		}
		return address.Unmap().String(), nil
	case "mac":
		hardware, err := net.ParseMAC(strings.TrimSpace(raw))
		if err != nil || len(hardware) != 6 {
			return "", errInvalidPseudonymValue
		}
		return strings.ToLower(hardware.String()), nil
	case "hostname", "domain", "registrable-domain":
		return normalizeDNSIdentity(raw)
	case "community-id":
		return normalizeOpaqueIdentifier(raw, maximumCommunityIDBytes)
	case "ja4":
		value, err := normalizeOpaqueIdentifier(raw, maximumJA4Bytes)
		if err != nil || len(value) < 8 {
			return "", errInvalidPseudonymValue
		}
		for _, character := range value {
			if character > unicode.MaxASCII || unicode.IsSpace(character) {
				return "", errInvalidPseudonymValue
			}
		}
		return strings.ToLower(value), nil
	default:
		return normalizeOpaqueIdentifier(raw, maximumIdentifierBytes)
	}
}

func normalizeOpaqueIdentifier(raw string, maximum int) (string, error) {
	value := strings.TrimSpace(raw)
	if len(value) == 0 || len(value) > maximum || !utf8.ValidString(value) {
		return "", errInvalidPseudonymValue
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return "", errInvalidPseudonymValue
		}
	}
	return value, nil
}

func normalizeDNSIdentity(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if len(value) == 0 || len(value) > 253 || !utf8.ValidString(value) {
		return "", errInvalidPseudonymValue
	}
	if _, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return "", errInvalidPseudonymValue
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errInvalidPseudonymValue
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' {
				continue
			}
			return "", errInvalidPseudonymValue
		}
	}
	return value, nil
}
