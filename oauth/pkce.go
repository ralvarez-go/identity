package oauth

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"go.ralva.dev/identity/v3/tokenhash"
)

const (
	minPKCEVerifierLen = 43
	maxPKCEVerifierLen = 128
)

// RandomToken returns a URL-safe random token backed by n random bytes.
func RandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("oauth: random bytes: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken returns the lowercase hex SHA-256 digest of raw.
func HashToken(raw string) string {
	return tokenhash.Sum(raw)
}

// VerifySecretHash compares raw against a hex-encoded SHA-256 digest in
// constant time.
func VerifySecretHash(raw, wantHash string) bool {
	if raw == "" || wantHash == "" {
		return false
	}

	return tokenhash.Matches(raw, wantHash)
}

// VerifyS256 validates a PKCE code_verifier against an S256 code_challenge
// per RFC 7636 §4.6.
func VerifyS256(verifier, challenge string) bool {
	if !validCodeVerifier(verifier) || challenge == "" {
		return false
	}

	return tokenhash.Equal(tokenhash.SumBase64URL(verifier), challenge)
}

func validCodeVerifier(v string) bool {
	if len(v) < minPKCEVerifierLen || len(v) > maxPKCEVerifierLen {
		return false
	}
	for i := range len(v) {
		if !isUnreservedPKCEChar(v[i]) {
			return false
		}
	}

	return true
}

func isUnreservedPKCEChar(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}

	return strings.IndexByte("-._~", b) >= 0
}
