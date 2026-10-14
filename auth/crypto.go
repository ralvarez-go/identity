package auth

import (
	"crypto/rand"
	"encoding/base64"
)

// generateToken generates a cryptographically random URL-safe token of fixed length.
func generateToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure is unrecoverable — this machine cannot be secure.
		panic("auth: crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
