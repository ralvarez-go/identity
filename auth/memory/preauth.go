package memory

import (
	"context"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// PreAuth implements auth.PreAuthStore.
var _ auth.PreAuthStore = (*PreAuth)(nil)

// PreAuth implements auth.PreAuthStore.
type PreAuth struct {
	tokens *ttlMap[string]
}

// NewPreAuth returns an empty store.
func NewPreAuth() *PreAuth {
	return &PreAuth{tokens: newTTLMap[string]()}
}

// Set implements auth.PreAuthStore.
func (p *PreAuth) Set(_ context.Context, token, userID string, ttl time.Duration) error {
	p.tokens.set(token, userID, ttl)

	return nil
}

// Get implements auth.PreAuthStore.
func (p *PreAuth) Get(_ context.Context, token string) (userID string, ok bool, err error) {
	userID, ok = p.tokens.get(token)

	return userID, ok, nil
}

// Delete implements auth.PreAuthStore.
func (p *PreAuth) Delete(_ context.Context, token string) error {
	p.tokens.delete(token)

	return nil
}
