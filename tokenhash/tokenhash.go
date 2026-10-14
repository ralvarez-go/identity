// Package tokenhash derives the value that is persisted for a bearer secret.
// Raw refresh tokens, one-time tokens, backup codes and personal access
// tokens are never stored; only their digest is, and every package that
// stores or looks one up must derive it the same way.
package tokenhash

import (
	"crypto/sha256"
	"encoding/hex"
)

// Sum returns the SHA-256 hex digest of the raw token string. It is the only
// value persisted to the database.
func Sum(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}
