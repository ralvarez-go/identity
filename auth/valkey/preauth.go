package valkey

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/valkey-io/valkey-go"

	"github.com/ralvarezdev/identity/v2/auth"
)

// PreAuth implements auth.PreAuthStore and auth.ScopedPreAuthStore backed by
// Valkey. A scoped value is stored as pool|app|user; a legacy value has no
// separator and is returned as a user-only entry.
// Tokens are stored raw (not hashed) because they are short-lived and
// consumed exactly once via Delete after a successful CompleteTwoFA.
type PreAuth struct {
	client valkey.Client
}

// NewPreAuth constructs a PreAuth store using the provided Valkey client.
func NewPreAuth(client valkey.Client) *PreAuth {
	return &PreAuth{client: client}
}

// SetScoped implements auth.ScopedPreAuthStore.
func (p *PreAuth) SetScoped(
	ctx context.Context, token, userID, poolID, appID string, ttl time.Duration,
) error {
	cmd := p.client.B().Set().
		Key(preAuthKey(token)).
		Value(poolID + "|" + appID + "|" + userID).
		Ex(positiveTTL(ttl, auth.DefaultPreAuthTTL)).
		Build()
	if err := p.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: set scoped pre-auth: %w", err)
	}

	return nil
}

// GetScoped implements auth.ScopedPreAuthStore.
func (p *PreAuth) GetScoped(
	ctx context.Context, token string,
) (userID, poolID, appID string, ok bool, err error) {
	cmd := p.client.B().Get().Key(preAuthKey(token)).Build()
	value, err := p.client.Do(ctx, cmd).ToString()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return "", "", "", false, nil
		}

		return "", "", "", false, fmt.Errorf("valkey: get scoped pre-auth: %w", err)
	}
	pool, rest, found := strings.Cut(value, "|")
	if !found {
		return value, "", "", true, nil
	}
	app, user, found := strings.Cut(rest, "|")
	if !found {
		return value, "", "", true, nil
	}

	return user, pool, app, true, nil
}

// Set stores token → userID with the given TTL (auth.DefaultPreAuthTTL when
// ttl <= 0; never below one second).
func (p *PreAuth) Set(ctx context.Context, token, userID string, ttl time.Duration) error {
	cmd := p.client.B().Set().
		Key(preAuthKey(token)).
		Value(userID).
		Ex(positiveTTL(ttl, auth.DefaultPreAuthTTL)).
		Build()
	if err := p.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: set pre-auth: %w", err)
	}
	return nil
}

// Get retrieves the userID mapped to token. Returns ok=false on a miss or
// expiry; never returns an error for a missing key.
func (p *PreAuth) Get(ctx context.Context, token string) (userID string, ok bool, _ error) {
	cmd := p.client.B().Get().Key(preAuthKey(token)).Build()
	id, err := p.client.Do(ctx, cmd).ToString()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("valkey: get pre-auth: %w", err)
	}
	return id, true, nil
}

// Delete removes token from the store, consuming it. Must be called after a
// successful CompleteTwoFA to prevent replay within the TTL window.
func (p *PreAuth) Delete(ctx context.Context, token string) error {
	cmd := p.client.B().Del().Key(preAuthKey(token)).Build()
	if err := p.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: delete pre-auth: %w", err)
	}
	return nil
}
