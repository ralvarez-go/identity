package identity

import (
	"context"
	"errors"

	"github.com/ralvarezdev/identity/v2/auth"
)

// guardLastPasskey refuses, with auth.ErrLastSignInMethod, to remove a passkey
// that is the user's only way in: no password, no other passkey, no linked
// account. An authenticator that cannot report the sign-in methods cannot be
// guarded, and the removal goes ahead as it did before the guard existed.
//
// It is a read before the write, so two removals racing each other can both
// pass; serialize them if that matters, as with Config.ProtectLastAdmin.
func (a *Service) guardLastPasskey(ctx context.Context, userID string) error {
	methods, err := a.SignInMethods(ctx, userID)
	if errors.Is(err, auth.ErrUnsupported) {
		return nil
	}
	if err != nil {
		return err
	}
	if methods.Passkeys > 0 && methods.Total() <= 1 {
		return auth.ErrLastSignInMethod
	}

	return nil
}
