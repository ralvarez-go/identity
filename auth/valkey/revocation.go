package valkey

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/valkey-io/valkey-go"

	"go.ralva.dev/identity/v3/auth"
)

const (
	// DefaultRevocationTTL matches the default access-token TTL: once a token
	// has expired there is nothing left to revoke, so a marker need not outlive
	// it.
	DefaultRevocationTTL = 15 * time.Minute
)

var (
	_ auth.RevocationChecker      = (*Revocation)(nil)           // the verifier-facing port
	_ auth.AccessTokenStore       = (*AccessTokenProjector)(nil) // the projector is itself a store
	_ auth.AccessTokenOwnerFinder = (*AccessTokenProjector)(nil)
)

// Revocation is the Valkey projection stateless verifiers read: a per-token
// deny-list plus a per-user invalidation epoch. identity is the only writer
// (RevokeToken / RevokeUserInvalidBefore, normally through
// AccessTokenProjector); verifiers only call the auth.RevocationChecker methods.
type Revocation struct {
	client valkey.Client
	ttl    time.Duration
}

// AccessTokenProjector wraps an auth.AccessTokenStore so that every revocation
// is also written to the Valkey projection verifiers read. Reads and saves pass
// through to the inner store, which stays authoritative.
type AccessTokenProjector struct {
	inner auth.AccessTokenStore
	rev   *Revocation
}

// NewRevocation constructs a Revocation. ttl <= 0 selects DefaultRevocationTTL.
func NewRevocation(client valkey.Client, ttl time.Duration) *Revocation {
	return &Revocation{client: client, ttl: positiveTTL(ttl, DefaultRevocationTTL)}
}

// RevokeToken records that the access token with tokenID is revoked. It is
// idempotent and expires with the token it revokes.
func (r *Revocation) RevokeToken(ctx context.Context, tokenID string) error {
	return r.set(ctx, revokedTokenKey(tokenID), "1")
}

// RevokeUserInvalidBefore records that every access token of userID issued
// before at is invalid ("sign out everywhere").
func (r *Revocation) RevokeUserInvalidBefore(ctx context.Context, userID string, at time.Time) error {
	return r.set(ctx, revokedUserEpochKey(userID), strconv.FormatInt(at.UTC().Unix(), 10))
}

// RevokeServiceAccountInvalidBefore records that every access token of the service account accountID issued
// before at is invalid: its secret was rotated, or the account was revoked. A verifier that checks service
// tokens locally reads it with ServiceAccountInvalidBefore, the way it reads a user's epoch.
func (r *Revocation) RevokeServiceAccountInvalidBefore(ctx context.Context, accountID string, at time.Time) error {
	return r.set(ctx, revokedServiceAccountEpochKey(accountID), strconv.FormatInt(at.UTC().Unix(), 10))
}

func (r *Revocation) set(ctx context.Context, key, value string) error {
	cmd := r.client.B().Set().Key(key).Value(value).Ex(r.ttl).Build()
	if err := r.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: set revocation: %w", err)
	}

	return nil
}

// IsTokenRevoked implements auth.RevocationChecker. A missing key means the
// token is not revoked.
func (r *Revocation) IsTokenRevoked(ctx context.Context, tokenID string) (bool, error) {
	cmd := r.client.B().Exists().Key(revokedTokenKey(tokenID)).Build()
	n, err := r.client.Do(ctx, cmd).AsInt64()
	if err != nil {
		return false, fmt.Errorf("valkey: is token revoked: %w", err)
	}

	return n > 0, nil
}

// InvalidBefore implements auth.RevocationChecker. A missing key means the user
// has no epoch.
func (r *Revocation) InvalidBefore(ctx context.Context, userID string) (time.Time, error) {
	return r.epoch(ctx, revokedUserEpochKey(userID))
}

// ServiceAccountInvalidBefore returns the service account's epoch: tokens issued before it are dead. A missing
// key means the account has no epoch.
func (r *Revocation) ServiceAccountInvalidBefore(ctx context.Context, accountID string) (time.Time, error) {
	return r.epoch(ctx, revokedServiceAccountEpochKey(accountID))
}

// epoch reads one invalidation epoch; a missing key is the zero time.
func (r *Revocation) epoch(ctx context.Context, key string) (time.Time, error) {
	cmd := r.client.B().Get().Key(key).Build()
	raw, err := r.client.Do(ctx, cmd).ToString()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return time.Time{}, nil
		}

		return time.Time{}, fmt.Errorf("valkey: invalid-before: %w", err)
	}

	sec, parseErr := strconv.ParseInt(raw, 10, 64)
	if parseErr != nil {
		return time.Time{}, fmt.Errorf("valkey: parse invalid-before: %w", parseErr)
	}

	return time.Unix(sec, 0).UTC(), nil
}

// NewAccessTokenProjector wraps inner; rev receives the projection writes.
func NewAccessTokenProjector(inner auth.AccessTokenStore, rev *Revocation) *AccessTokenProjector {
	return &AccessTokenProjector{inner: inner, rev: rev}
}

// SaveAccessToken implements auth.AccessTokenStore.
func (p *AccessTokenProjector) SaveAccessToken(ctx context.Context, t auth.AccessToken) error {
	if err := p.inner.SaveAccessToken(ctx, t); err != nil {
		return fmt.Errorf("valkey: save access token: %w", err)
	}

	return nil
}

// IsAccessTokenActive implements auth.AccessTokenStore.
func (p *AccessTokenProjector) IsAccessTokenActive(ctx context.Context, id string) (bool, error) {
	active, err := p.inner.IsAccessTokenActive(ctx, id)
	if err != nil {
		return false, fmt.Errorf("valkey: check access token: %w", err)
	}

	return active, nil
}

// FindAccessTokenOwner implements auth.AccessTokenOwnerFinder by asking the wrapped store, or reports
// auth.ErrUnsupported when it cannot say, which makes Logout revoke without a pool check as before.
func (p *AccessTokenProjector) FindAccessTokenOwner(ctx context.Context, id string) (string, error) {
	finder, ok := p.inner.(auth.AccessTokenOwnerFinder)
	if !ok {
		return "", auth.ErrUnsupported
	}
	owner, err := finder.FindAccessTokenOwner(ctx, id)
	if err != nil {
		return "", fmt.Errorf("valkey: find access token owner: %w", err)
	}

	return owner, nil
}

// RevokeAccessToken revokes in the store, then in the projection.
func (p *AccessTokenProjector) RevokeAccessToken(ctx context.Context, id string) error {
	if err := p.inner.RevokeAccessToken(ctx, id); err != nil {
		return fmt.Errorf("valkey: revoke access token: %w", err)
	}

	return p.rev.RevokeToken(ctx, id)
}

// RevokeAllAccessTokens revokes in the store, then sets the user's epoch.
func (p *AccessTokenProjector) RevokeAllAccessTokens(ctx context.Context, userID string) error {
	if err := p.inner.RevokeAllAccessTokens(ctx, userID); err != nil {
		return fmt.Errorf("valkey: revoke all access tokens: %w", err)
	}

	return p.rev.RevokeUserInvalidBefore(ctx, userID, time.Now().UTC())
}
