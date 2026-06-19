package auth

import "context"

// AccessTokenStore persists issued access tokens for per-token revocation.
// The raw JWT is never stored; only its SHA-256 hash is persisted.
// One active access token corresponds to one active session credential.
type AccessTokenStore interface {
	// SaveAccessToken persists a new access token. t.Hash must be set; t.Raw is ignored.
	SaveAccessToken(ctx context.Context, t AccessToken) error

	// IsAccessTokenActive returns true when the token identified by id exists
	// and has not been revoked. Called on every authenticated request.
	IsAccessTokenActive(ctx context.Context, id string) (bool, error)

	// RevokeAccessToken marks the token identified by id as revoked.
	RevokeAccessToken(ctx context.Context, id string) error

	// RevokeAllAccessTokens revokes every access token belonging to userID.
	// Called on LogoutAll, password reset, and account suspension.
	RevokeAllAccessTokens(ctx context.Context, userID string) error
}

// RefreshTokenStore persists refresh tokens and drives session management.
// One active refresh token represents one active device session.
type RefreshTokenStore interface {
	// SaveRefreshToken persists a new refresh token. t.Hash must be set; t.Raw is ignored.
	SaveRefreshToken(ctx context.Context, t RefreshToken) error

	// FindRefreshTokenByHash retrieves the token whose hash matches, regardless
	// of revocation status (needed for reuse-detection lineage tracing).
	// Returns ErrNotFound when no match exists.
	FindRefreshTokenByHash(ctx context.Context, hash string) (RefreshToken, error)

	// RevokeRefreshToken marks the token identified by id as revoked.
	RevokeRefreshToken(ctx context.Context, id string) error

	// RevokeAllRefreshTokens revokes every refresh token belonging to userID.
	RevokeAllRefreshTokens(ctx context.Context, userID string) error

	// ListSessionsByUser returns the safe Session projection for all active
	// (non-revoked, non-expired) refresh tokens owned by userID.
	ListSessionsByUser(ctx context.Context, userID string) ([]Session, error)

	// RotateRefreshToken atomically revokes the token whose hash is oldHash
	// and persists newToken in a single database operation.
	// Returns ErrTokenReuse when oldHash is already revoked — the caller must
	// then call RevokeAllRefreshTokens to invalidate the entire rotation
	// family as a token-theft mitigation.
	RotateRefreshToken(ctx context.Context, oldHash string, newToken RefreshToken) error
}
