package identity

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go.ralva.dev/identity/v3/auth"
)

// ottRevoker is the optional capability of the Authenticator to invalidate a
// user's unused one-time tokens of one kind. *auth.Service provides it when the
// OTT store supports revocation (auth.ErrUnsupported otherwise).
type ottRevoker interface {
	RevokeOTTs(ctx context.Context, userID string, kind auth.OTTKind) error
}

// boundOTTIssuer is the capability of the Authenticator to issue a one-time token
// bound to a value (see auth.OTTBoundTo). *auth.Service provides it.
type boundOTTIssuer interface {
	IssueBoundOTT(
		ctx context.Context, userID string, kind auth.OTTKind, ttl time.Duration, bound string,
	) (string, error)
}

// revokeOTTs invalidates userID's earlier unused one-time tokens of the given
// kinds so a stale link mailed before a password change, reset or email change
// cannot be replayed. It is best-effort: an Authenticator without the
// capability, a store that reports auth.ErrUnsupported, or a failure (logged)
// never fails the surrounding operation.
func (a *Service) revokeOTTs(ctx context.Context, userID string, kinds ...auth.OTTKind) {
	revoker, ok := a.authn.(ottRevoker)
	if !ok {
		return
	}
	for _, kind := range kinds {
		err := revoker.RevokeOTTs(ctx, userID, kind)
		if err == nil || errors.Is(err, auth.ErrUnsupported) {
			continue
		}
		a.logger().WarnContext(ctx, "app: revoke stale one-time tokens failed",
			slog.String("user_id", userID), slog.String("kind", string(kind)), slog.Any("error", err))
	}
}

// logger returns Config.Logger or slog.Default().
func (a *Service) logger() *slog.Logger {
	if a.cfg.Logger != nil {
		return a.cfg.Logger
	}
	return slog.Default()
}
