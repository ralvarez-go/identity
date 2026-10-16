package auth

import "context"

// TokenIssuer issues and validates access/refresh credentials.
// The signing algorithm, format, and internal storage strategy are entirely
// adapter concerns — the domain is agnostic to JWT vs opaque tokens.
//
// The adapters in auth/jwt/ implement this interface with JWT access tokens and
// cryptographically random opaque strings for refresh tokens: Issuer signs
// HS256 with a shared secret (in-process use), KeyedIssuer signs EdDSA and
// publishes a JWKS so verify-only services need no secret. KeyedIssuer can also
// accept HS256 tokens through KeyedConfig.LegacySecret during a migration; the
// verify-only Verifier never does.
type TokenIssuer interface {
	// IssueAccess creates a new signed access token for the given subject.
	// The returned AccessToken carries both the raw JWT (Raw) and its
	// SHA-256 hash (Hash). Raw is transient — never pass it to a store.
	IssueAccess(ctx context.Context, subject string, claims Claims) (AccessToken, error)

	// IssueRefresh creates a new opaque refresh token for userID.
	// DeviceInfo is recorded on the token so session listings can show
	// device and location context to the user.
	// The returned RefreshToken carries the raw random value (Raw) and its
	// SHA-256 hash (Hash). Raw is transient — never pass it to a store.
	IssueRefresh(ctx context.Context, userID string, device DeviceInfo) (RefreshToken, error)

	// ValidateAccess verifies the token's signature and its expiry. The
	// adapter sets no iss/aud claims and therefore checks none; tokens are
	// bound to this deployment by the signing secret alone. Returns
	// ErrTokenExpired or ErrTokenInvalid on failure.
	// Does NOT check revocation — that is the caller's responsibility via
	// AccessTokenStore.IsActive.
	ValidateAccess(ctx context.Context, raw string) (Claims, error)
}
