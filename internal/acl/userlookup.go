// Package acl provides the anti-corruption layer between the auth and user
// bounded contexts. auth declares auth.UserLookup; this package adapts
// user.UserService to satisfy that port without auth importing user.
package acl

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/identity/auth"
	"github.com/ralvarezdev/identity/user"
)

type UserLookupAdapter struct {
	svc user.UserService
}

// UserLookupFrom adapts a user.UserService to the auth.UserLookup port.
// It translates user domain errors to auth domain errors and projects
// user.User to the narrower auth.UserIdentity value object.
func UserLookupFrom(svc user.UserService) *UserLookupAdapter {
	return &UserLookupAdapter{svc: svc}
}

func (a *UserLookupAdapter) FindByEmail(ctx context.Context, email string) (auth.UserIdentity, error) {
	u, err := a.svc.GetByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return auth.UserIdentity{}, auth.ErrNotFound
		}
		return auth.UserIdentity{}, fmt.Errorf("acl: find by email: %w", err)
	}
	return toIdentity(u), nil
}

func (a *UserLookupAdapter) FindByID(ctx context.Context, id string) (auth.UserIdentity, error) {
	u, err := a.svc.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return auth.UserIdentity{}, auth.ErrNotFound
		}
		return auth.UserIdentity{}, fmt.Errorf("acl: find by id: %w", err)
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
