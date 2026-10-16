package auth

import (
	"context"
	"time"
)

// RevocationChecker reports access-token revocation to stateless verifiers that
// hold only public keys: a per-token deny-list plus a per-user epoch for
// "sign out everywhere". A miss means not revoked. It is the read side; the
// issuer (identity) is the only writer.
type RevocationChecker interface {
	// IsTokenRevoked reports whether the token with the given jti is revoked.
	IsTokenRevoked(ctx context.Context, tokenID string) (bool, error)

	// InvalidBefore returns the instant before which userID's access tokens are
	// invalid — the epoch set by "sign out everywhere". A zero time means the
	// user has no epoch.
	InvalidBefore(ctx context.Context, userID string) (time.Time, error)
}

// RevokedByEpoch reports whether the claims predate the user's invalidation
// epoch. A zero epoch (or unset IssuedAt) never revokes.
func (c Claims) RevokedByEpoch(epoch time.Time) bool {
	return !epoch.IsZero() && !c.IssuedAt.IsZero() && c.IssuedAt.Before(epoch)
}
