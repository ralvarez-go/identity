// Package password implements auth.PasswordHasher using bcrypt.
package password

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/bcrypt"

	"github.com/ralvarezdev/identity/v2/auth"
)

// Hasher implements auth.PasswordHasher with bcrypt at a configurable cost.
type Hasher struct {
	cost int
}

// New constructs a Hasher. cost must be in [bcrypt.MinCost, bcrypt.MaxCost];
// values outside that range fall back to bcrypt.DefaultCost.
func New(cost int) *Hasher {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		cost = bcrypt.DefaultCost
	}
	return &Hasher{cost: cost}
}

// Hash derives a bcrypt hash from plain.
func (h *Hasher) Hash(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), h.cost)
	if err != nil {
		return "", fmt.Errorf("password: hash: %w", err)
	}
	return string(b), nil
}

// Verify returns nil when plain matches hash, or auth.ErrInvalidCredentials
// when it does not. Other bcrypt errors (malformed hash) are wrapped.
func (h *Hasher) Verify(plain, hash string) error {
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return auth.ErrInvalidCredentials
		}
		return fmt.Errorf("password: verify: %w", err)
	}
	return nil
}

// NeedsRehash returns true when the stored hash was produced at a lower cost
// than the current Hasher configuration. The caller should silently upgrade
// on the next successful login.
func (h *Hasher) NeedsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		return true // malformed hash — must be replaced
	}
	return cost < h.cost
}
