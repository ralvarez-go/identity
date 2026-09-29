package pat

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

const (
	// DefaultTokenPrefix is prepended to generated raw tokens when the caller
	// supplies none, so a token is recognizable by inspection alone (same idea
	// as GitHub's "ghp_" prefixes). Consuming apps normally pass their own.
	DefaultTokenPrefix = "pat_"

	// tokenRandBytes is the entropy encoded into a raw token, matching the
	// refresh-token size.
	tokenRandBytes = 32

	// displayPrefixLen is how much of the raw token is kept as the display-only
	// TokenPrefix, letting a user tell tokens apart in a list without the
	// server storing (or being able to show again) the raw value.
	displayPrefixLen = 12
)

// GenerateToken returns a new raw token — prefix followed by 64 hex characters
// of randomness — and its SHA-256 hex hash. An empty prefix uses
// DefaultTokenPrefix. The raw value is handed to the caller exactly once and
// never stored; only the hash is persisted.
func GenerateToken(prefix string) (raw, hash string, err error) {
	if prefix == "" {
		prefix = DefaultTokenPrefix
	}

	buf := make([]byte, tokenRandBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("pat: generate token: %w", err)
	}
	raw = prefix + hex.EncodeToString(buf)

	return raw, HashToken(raw), nil
}

// HashToken returns the SHA-256 hex digest of a raw token, for storing or
// looking it up without ever persisting the raw value. It hashes the whole
// string, so tokens issued under any prefix verify identically.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))

	return hex.EncodeToString(sum[:])
}

// DisplayPrefix returns the display-only leading slice of a raw token, stored
// as TokenPrefix.
func DisplayPrefix(raw string) string {
	if len(raw) <= displayPrefixLen {
		return raw
	}

	return raw[:displayPrefixLen]
}
