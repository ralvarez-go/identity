package auth

import "context"

// AccessTokenWriter creates and revokes access tokens.
type AccessTokenWriter interface {
	// SaveAccessToken persists a new access token. t.Hash must be set; t.Raw is ignored.
	SaveAccessToken(ctx context.Context, t AccessToken) error

	// RevokeAccessToken marks the token identified by id as revoked.
	RevokeAccessToken(ctx context.Context, id string) error

	// RevokeAllAccessTokens revokes every access token belonging to userID.
	// Called on LogoutAll, password reset, and account suspension.
	RevokeAllAccessTokens(ctx context.Context, userID string) error
}

// AccessTokenChecker reports on access-token revocation status.
type AccessTokenChecker interface {
	// IsAccessTokenActive returns true when the token identified by id exists
	// and has not been revoked. Called on every authenticated request.
	IsAccessTokenActive(ctx context.Context, id string) (bool, error)
}

// AccessTokenSharedFinder is an optional capability of an AccessTokenStore: it
// reports whether the token was issued with the shared bit, so the service can
// re-check the pool's policy after the store's own filter. The Postgres store
// applies the policy in SQL; the memory adapter implements this.
type AccessTokenSharedFinder interface {
	IsAccessTokenShared(ctx context.Context, id string) (bool, error)
}

// AccessTokenStore persists issued access tokens for per-token revocation.
// The raw JWT is never stored; only its SHA-256 hash is persisted.
// One active access token corresponds to one active session credential.
type AccessTokenStore interface {
	AccessTokenWriter
	AccessTokenChecker
}

// RefreshTokenWriter creates and revokes refresh tokens.
type RefreshTokenWriter interface {
	// SaveRefreshToken persists a new refresh token. t.Hash must be set; t.Raw is ignored.
	SaveRefreshToken(ctx context.Context, t RefreshToken) error

	// RevokeRefreshToken marks the token identified by id as revoked.
	RevokeRefreshToken(ctx context.Context, id string) error

	// RevokeAllRefreshTokens revokes every refresh token belonging to userID.
	RevokeAllRefreshTokens(ctx context.Context, userID string) error
}

// RefreshTokenReader retrieves refresh tokens and session projections.
type RefreshTokenReader interface {
	// FindRefreshTokenByHash retrieves the token whose hash matches, regardless
	// of revocation status (needed for reuse-detection lineage tracing).
	// Returns ErrNotFound when no match exists.
	FindRefreshTokenByHash(ctx context.Context, hash string) (RefreshToken, error)

	// ListSessionsByUser returns the safe Session projection for all active
	// (non-revoked, non-expired) refresh tokens owned by userID.
	ListSessionsByUser(ctx context.Context, userID string) ([]Session, error)
}

// RefreshTokenRotator atomically rotates a refresh token.
type RefreshTokenRotator interface {
	// RotateRefreshToken atomically revokes the token whose hash is oldHash
	// and persists newToken in a single database operation.
	// Returns ErrTokenReuse when oldHash is already revoked — the caller must
	// then call RevokeAllRefreshTokens to invalidate the entire rotation
	// family as a token-theft mitigation.
	RotateRefreshToken(ctx context.Context, oldHash string, newToken RefreshToken) error
}

// RefreshTokenStore persists refresh tokens and drives session management.
// One active refresh token represents one active device session.
type RefreshTokenStore interface {
	RefreshTokenWriter
	RefreshTokenReader
	RefreshTokenRotator
}
