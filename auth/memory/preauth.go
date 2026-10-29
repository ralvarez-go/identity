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
	scoped *ttlMap[preAuthScope]
}

// preAuthScope is the value of a scoped pending second factor.
type preAuthScope struct {
	userID string
	poolID string
	appID  string
}

// NewPreAuth returns an empty store.
func NewPreAuth() *PreAuth {
	return &PreAuth{
		tokens: newTTLMap[string](),
		scoped: newTTLMap[preAuthScope](),
	}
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

// SetScoped implements auth.ScopedPreAuthStore.
func (p *PreAuth) SetScoped(
	_ context.Context, token, userID, poolID, appID string, ttl time.Duration,
) error {
	p.scoped.set(token, preAuthScope{userID: userID, poolID: poolID, appID: appID}, ttl)

	return nil
}

// GetScoped implements auth.ScopedPreAuthStore.
func (p *PreAuth) GetScoped(
	_ context.Context, token string,
) (userID, poolID, appID string, ok bool, err error) {
	value, ok := p.scoped.get(token)
	if !ok {
		return "", "", "", false, nil
	}

	return value.userID, value.poolID, value.appID, true, nil
}
