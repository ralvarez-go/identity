package tokenhash

import (
	"crypto/subtle"
	"errors"
	"strings"
)

// SHA256 is the first scheme: SHA-256 in hex, what Sum returns. It is the only
// one written today, without a label; a stored digest that names no scheme is
// read as it (ADR 0012). A later scheme is stored as "<scheme>:<digest>", so
// rows of both live side by side and none has to be rewritten first.
const SHA256 Scheme = "sha256"

// schemeSeparator ends the label of a stored digest.
const schemeSeparator = ":"

// ErrUnknownScheme is returned for a stored value that names no scheme this
// package knows, or is not a digest at all.
var ErrUnknownScheme = errors.New("tokenhash: unknown digest scheme")

// Scheme names how a stored digest was derived.
type Scheme string

// SchemeOf returns the scheme of a stored digest. It never reports the value
// itself in an error.
func SchemeOf(stored string) (Scheme, error) {
	scheme, _, err := split(stored)

	return scheme, err
}

// Matches reports whether stored is the digest of raw, under the scheme stored
// names, comparing in constant time. A value of an unknown scheme matches
// nothing.
func Matches(raw, stored string) bool {
	scheme, digest, err := split(stored)
	if err != nil || scheme != SHA256 {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(Sum(raw)), []byte(digest)) == 1
}

// split reads a stored digest into its scheme and digest.
func split(stored string) (Scheme, string, error) {
	label, digest, labelled := strings.Cut(stored, schemeSeparator)
	if !labelled {
		label, digest = string(SHA256), stored
	}
	if Scheme(label) != SHA256 || !isHexDigest(digest) {
		return "", "", ErrUnknownScheme
	}

	return SHA256, digest, nil
}

// isHexDigest reports whether digest is a lowercase hex SHA-256.
func isHexDigest(digest string) bool {
	if len(digest) != len(Sum("")) {
		return false
	}

	return strings.Trim(digest, "0123456789abcdef") == ""
}
