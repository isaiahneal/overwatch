package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
)

var ErrUnauthorized = errors.New("sensor authentication failed")

type Tokens map[string]string

func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (tokens Tokens) Authenticate(sensorID, authorization string) error {
	expected, ok := tokens[sensorID]
	if !ok || !strings.HasPrefix(authorization, "Bearer ") {
		return ErrUnauthorized
	}
	actual := Hash(strings.TrimPrefix(authorization, "Bearer "))
	if len(actual) != len(expected) || subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return ErrUnauthorized
	}
	return nil
}

// AuthenticateAny verifies a bearer token before the event body is decoded.
// It returns the single sensor identity bound to that token and rejects
// ambiguous duplicate-token configuration.
func (tokens Tokens) AuthenticateAny(authorization string) (string, error) {
	if !strings.HasPrefix(authorization, "Bearer ") {
		return "", ErrUnauthorized
	}
	actual := Hash(strings.TrimPrefix(authorization, "Bearer "))
	matchedSensorID := ""
	matches := 0
	for sensorID, expected := range tokens {
		if len(actual) == len(expected) && subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1 {
			matchedSensorID = sensorID
			matches++
		}
	}
	if matches != 1 {
		return "", ErrUnauthorized
	}
	return matchedSensorID, nil
}
