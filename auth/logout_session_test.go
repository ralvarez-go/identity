package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// strictAccess refuses to revoke an access token without an id, as the Postgres store does (an empty
// string is not a UUID).
type strictAccess struct{ *memAccess }

func (s strictAccess) RevokeAccessToken(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("invalid input syntax for type uuid")
	}

	return s.memAccess.RevokeAccessToken(ctx, id)
}

func TestLogoutWithoutAnAccessTokenIdStillEndsTheRefreshSession(t *testing.T) {
	t.Parallel()
	r, raw := refreshRig(t, Config{})
	r.svc.access = strictAccess{r.access}

	// A session whose access token has expired (or was never presented) can still sign out.
	if err := r.svc.Logout(ctx, "", raw); err != nil {
		t.Fatalf("Logout without an access token id = %v, want nil", err)
	}
	if r.refresh.tokens[tokenhash.Sum(raw)].RevokedAt == nil {
		t.Error("the refresh token was not revoked")
	}
}
