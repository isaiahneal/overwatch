package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory      = 64 * 1024
	argonIterations  = 3
	argonParallelism = 2
	argonSaltBytes   = 16
	argonKeyBytes    = 32
	minimumPassword  = 6
	maximumPassword  = 1024
)

// HashPassword returns a self-describing Argon2id encoded value. The plaintext
// is never retained by this package and every call uses a fresh random salt.
func HashPassword(password []byte) (string, error) {
	if len(password) < minimumPassword || len(password) > maximumPassword {
		return "", errors.New("password must be between 6 and 1024 bytes")
	}
	salt := make([]byte, argonSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey(password, salt, argonIterations, argonMemory, argonParallelism, argonKeyBytes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonIterations, argonParallelism, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(encoded string, password []byte) bool {
	if len(password) == 0 || len(password) > maximumPassword {
		return false
	}
	parameters, salt, expected, err := parseArgon2id(encoded)
	if err != nil {
		return false
	}
	keyLength := uint32(len(expected)) // #nosec G115 -- parseArgon2id bounds the decoded key to 16-64 bytes.
	actual := argon2.IDKey(password, salt, parameters.iterations, parameters.memory, parameters.parallelism, keyLength)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

type argonParameters struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
}

func parseArgon2id(encoded string) (argonParameters, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return argonParameters{}, nil, nil, errors.New("invalid Argon2id encoding")
	}
	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return argonParameters{}, nil, nil, errors.New("invalid Argon2id parameters")
	}
	// Refuse attacker-controlled resource amplification if a corrupted value is
	// ever read from the credential table.
	if memory < 8*1024 || memory > 256*1024 || iterations < 1 || iterations > 8 || parallelism < 1 || parallelism > 8 {
		return argonParameters{}, nil, nil, errors.New("Argon2id parameters outside safe bounds")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return argonParameters{}, nil, nil, errors.New("invalid Argon2id salt")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return argonParameters{}, nil, nil, errors.New("invalid Argon2id key")
	}
	return argonParameters{memory: memory, iterations: iterations, parallelism: parallelism}, salt, key, nil
}
