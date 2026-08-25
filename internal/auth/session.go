package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

const SessionCookieName = "overwatch_session"

func NewOpaqueToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate opaque token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func HashOpaqueToken(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// ParseOpaqueToken accepts only the canonical 32-byte base64url form emitted
// by NewOpaqueToken. It keeps malformed cookie input out of session lookups.
func ParseOpaqueToken(value string) (string, error) {
	if len(value) != 43 {
		return "", errors.New("opaque token has invalid length")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return "", errors.New("opaque token is not canonical base64url")
	}
	return value, nil
}

func HashUserAgent(value string) string {
	if len(value) > 4096 {
		value = value[:4096]
	}
	return HashOpaqueToken(value)
}
