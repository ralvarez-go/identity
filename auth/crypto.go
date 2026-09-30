package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// HashToken returns the SHA-256 hex digest of the raw token string.
// This is the only value persisted to the database; raw tokens are never
// stored. It is exported so consumers and sibling packages (auth/jwt, pat)
// hash tokens the same way instead of keeping their own copies.
func HashToken(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

// generateToken generates a cryptographically random URL-safe token of fixed length.
func generateToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is unrecoverable — this machine cannot be secure.
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
