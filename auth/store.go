package auth

import "context"

// AccessTokenStore persists issued access tokens for revocation checks.
// The raw JWT is never stored; only its SHA-256 hash is persisted.
// One active access token corresponds to one active session credential.
type AccessTokenStore interface {
	// Save persists a new access token. t.Hash must be set; t.Raw is ignored.
	Save(ctx context.Context, t AccessToken) error

	// IsActive returns true when the token identified by id exists and has not
	// been revoked. Used on every authenticated request.
	IsActive(ctx context.Context, id string) (bool, error)

	// Revoke marks the token identified by id as revoked.
	Revoke(ctx context.Context, id string) error

	// RevokeAllForUser revokes every access token belonging to userID.
	// Called on LogoutAll, password reset, and account suspension.
	RevokeAllForUser(ctx context.Context, userID string) error
}

// RefreshTokenStore persists refresh tokens and drives session management.
// One active refresh token = one active session.
type RefreshTokenStore interface {
	// Save persists a new refresh token. t.Hash must be set; t.Raw is ignored.
	Save(ctx context.Context, t RefreshToken) error

	// FindByHash retrieves the token whose hash matches, regardless of
	// revocation status (needed for reuse-detection lineage).
	// Returns ErrNotFound when no match exists.
	FindByHash(ctx context.Context, hash string) (RefreshToken, error)

	// Revoke marks the token identified by id as revoked.
	Revoke(ctx context.Context, id string) error

	// RevokeAllForUser revokes every refresh token belonging to userID.
	RevokeAllForUser(ctx context.Context, userID string) error

	// ListSessionsByUser returns the safe Session projection for all active
	// (non-revoked, non-expired) refresh tokens owned by userID.
	ListSessionsByUser(ctx context.Context, userID string) ([]Session, error)

	// Rotate atomically revokes the token whose hash is oldHash and persists
	// newToken in a single database operation. Returns ErrTokenReuse when
	// oldHash is already revoked — the caller must then call RevokeAllForUser
	// to invalidate the entire rotation family (theft mitigation).
	Rotate(ctx context.Context, oldHash string, newToken RefreshToken) error
}
