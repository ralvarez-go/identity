package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// LinkedAccount is the account-settings view of a provider linked to a user.
// The provider's sealed tokens are not part of it.
type LinkedAccount struct {
	CreatedAt  time.Time
	LastUsedAt *time.Time
	ID         string
	Provider   string
	Email      string
	// EmailVerified is whether the provider vouched for Email when it was linked.
	EmailVerified bool
}

// LinkedAccounts lists the provider accounts linked to userID, ordered by
// provider, for account settings. It returns auth.ErrUnsupported when no
// account store is configured (Deps.Accounts).
func (a *Service) LinkedAccounts(ctx context.Context, userID string) ([]LinkedAccount, error) {
	if a.accounts == nil {
		return nil, auth.ErrUnsupported
	}
	accounts, err := a.accounts.ListAccountsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("app: list linked accounts: %w", err)
	}
	out := make([]LinkedAccount, 0, len(accounts))
	for _, acct := range accounts {
		out = append(out, LinkedAccount{
			CreatedAt:     acct.CreatedAt,
			LastUsedAt:    acct.LastUsedAt,
			ID:            acct.ID,
			Provider:      acct.Provider,
			Email:         acct.Email,
			EmailVerified: acct.EmailVerified,
		})
	}

	return out, nil
}

// UnlinkAccount removes one of the signed-in user's linked accounts. It needs
// a fresh session (auth.ErrStaleSession beyond Config.FreshSessionAge), because
// removing a way in is as sensitive as adding one. An id that is not the
// user's own is auth.ErrAccountNotFound, and auth.ErrLastSignInMethod refuses
// to remove the account when it is the user's only way to sign in (no
// password, no passkey, no other account). The guard is a read before the
// write, so two unlinks racing each other can both pass.
func (a *Service) UnlinkAccount(ctx context.Context, claims auth.Claims, accountID string) error {
	if a.accounts == nil {
		return auth.ErrUnsupported
	}
	if err := auth.RequireFresh(claims, a.cfg.FreshSessionAge); err != nil {
		return fmt.Errorf("app: unlink account: %w", err)
	}
	owned, err := a.accounts.ListAccountsByUser(ctx, claims.UserID)
	if err != nil {
		return fmt.Errorf("app: unlink account: %w", err)
	}
	found := false
	for _, acct := range owned {
		if acct.ID == accountID {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("app: unlink account: %w", auth.ErrAccountNotFound)
	}
	methods, err := a.SignInMethods(ctx, claims.UserID)
	if err != nil {
		return fmt.Errorf("app: unlink account: %w", err)
	}
	if methods.Total() <= 1 {
		return fmt.Errorf("app: unlink account: %w", auth.ErrLastSignInMethod)
	}
	if err = a.accounts.DeleteAccount(ctx, claims.UserID, accountID); err != nil {
		return fmt.Errorf("app: unlink account: %w", err)
	}

	return nil
}

// removeLinkedAccounts deletes every provider account linked to userID. Erasing
// an account calls it before the user is soft-deleted (ADR 0002 section 6): a
// soft delete triggers no cascade, and a link left behind would keep the
// provider subject taken. A failure stops the erase with the user still there,
// and a retry deletes what is left. An account that is already gone (a retry, a
// concurrent unlink) is not an error. With no account store there is nothing to
// do.
func (a *Service) removeLinkedAccounts(ctx context.Context, userID string) error {
	if a.accounts == nil {
		return nil
	}
	accounts, err := a.accounts.ListAccountsByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("list linked accounts: %w", err)
	}
	for _, acct := range accounts {
		if err = a.accounts.DeleteAccount(
			ctx,
			userID,
			acct.ID,
		); err != nil &&
			!errors.Is(err, auth.ErrAccountNotFound) {
			return fmt.Errorf("remove linked account: %w", err)
		}
	}

	return nil
}
