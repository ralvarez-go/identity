package serviceaccount

import (
	"slices"
	"strings"
)

const (
	// clientIDSeparator joins the pool id and the random part. It is a dot because a
	// colon is not allowed in a client id sent with HTTP Basic (RFC 6749 section 2.3.1).
	clientIDSeparator = "."
	// uuidTextLen is the length of a canonical lower-case UUID.
	uuidTextLen = 36
)

// uuidDashes are the offsets of the four dashes of 8-4-4-4-12.
var uuidDashes = [...]int{8, 13, 18, 23}

// FormatClientID builds the client id of an account of poolID: "<pool id>.<random>".
// Nothing in it is secret; the pool id is only a routing hint, because Authenticate
// checks the secret inside the pool the context names.
func FormatClientID(poolID, random string) string {
	return poolID + clientIDSeparator + random
}

// ParseClientID returns the pool a prefixed client id names. It reports false for a
// legacy id (no dot) and for a malformed one: the prefix must be a canonical
// lower-case UUID and the rest a non-empty hex string.
func ParseClientID(clientID string) (poolID string, ok bool) {
	pool, random, found := strings.Cut(clientID, clientIDSeparator)
	if !found || !isCanonicalUUID(pool) || !isHex(random) {
		return "", false
	}

	return pool, true
}

// IsLegacyClientID reports whether clientID has the form accounts had before the pool
// prefix: not empty and with no dot. A dotted id that does not parse is malformed,
// not legacy.
func IsLegacyClientID(clientID string) bool {
	return clientID != "" && !strings.Contains(clientID, clientIDSeparator)
}

// isCanonicalUUID reports whether s is a lower-case 8-4-4-4-12 UUID.
func isCanonicalUUID(s string) bool {
	if len(s) != uuidTextLen {
		return false
	}
	for i, r := range s {
		if slices.Contains(uuidDashes[:], i) {
			if r != '-' {
				return false
			}
		} else if !isHexRune(r) {
			return false
		}
	}

	return true
}

// isHex reports whether s is a non-empty lower-case hex string.
func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !isHexRune(r) {
			return false
		}
	}

	return true
}

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')
}
