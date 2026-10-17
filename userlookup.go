package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/user"
)

// userLookup is the anti-corruption adapter between the auth and user
// contexts: auth declares auth.UserLookup, this adapts user.Accounts to it so
// auth never imports user.
type userLookup struct {
	svc user.Accounts
}

// userLookupFrom adapts a user.Accounts to the auth.UserLookup port.
// It translates user domain errors to auth domain errors and projects
// user.User to the narrower auth.UserIdentity value object.
func userLookupFrom(svc user.Accounts) *userLookup {
	return &userLookup{svc: svc}
}

func (a *userLookup) FindByEmail(ctx context.Context, email string) (auth.UserIdentity, error) {
	u, err := a.svc.GetByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return auth.UserIdentity{}, auth.ErrNotFound
		}
		return auth.UserIdentity{}, fmt.Errorf("identity: find by email: %w", err)
	}
	return toIdentity(u), nil
}

// FindByID finds a user of the scoped pool: an id that belongs to another pool
// is as good as unknown, so a refresh token or session of one application's
// user is unusable while acting for another. A user with no pool is in the
// default pool, which is also what an unscoped call acts in.
func (a *userLookup) FindByID(ctx context.Context, id string) (auth.UserIdentity, error) {
	u, err := a.svc.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return auth.UserIdentity{}, auth.ErrNotFound
		}
		return auth.UserIdentity{}, fmt.Errorf("identity: find by id: %w", err)
	}
	pool := u.PoolID
	if pool == "" {
		pool = scope.DefaultPoolID
	}
	if pool != scope.Pool(ctx) {
		return auth.UserIdentity{}, auth.ErrNotFound
	}
	return toIdentity(u), nil
}

func toIdentity(u user.User) auth.UserIdentity {
	return auth.UserIdentity{
		ID:           u.ID,
		Email:        u.Email.String(),
		Name:         u.Name,
		PasswordHash: u.PasswordHash,
		TOTPSecret:   u.TOTPSecret,
		TOTPEnabled:  u.TOTPEnabled,
		Verified:     u.Status == user.StatusActive,
		Disabled:     u.Status == user.StatusSuspended || u.Status == user.StatusDeleted,
	}
}
