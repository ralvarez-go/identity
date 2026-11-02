package identity

import (
	"context"
	"errors"
	"fmt"

	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/user"
)

// FindUserByEmail returns the active account matching emailAddr. Returns
// user.ErrNotFound when no account has that address. Intended for consumer
// features that resolve a user from an email — e.g. sharing a resource with
// another account — so callers need not depend on the user service directly.
func (a *Service) FindUserByEmail(ctx context.Context, emailAddr string) (user.User, error) {
	u, err := a.users.GetByEmail(ctx, canonicalEmail(emailAddr))
	if err != nil {
		return user.User{}, fmt.Errorf("app: find user by email: %w", err)
	}
	return u, nil
}

// GetUser returns the account with the given id. Returns user.ErrNotFound when
// the account is absent or soft-deleted.
func (a *Service) GetUser(ctx context.Context, id string) (user.User, error) {
	u, err := a.users.GetByID(ctx, id)
	if err != nil {
		return user.User{}, fmt.Errorf("app: get user: %w", err)
	}
	return u, nil
}

// GetUsersByIDs resolves a set of user IDs to their accounts in one round trip.
// Missing or deleted IDs are simply absent from the result. Useful for
// rendering lists that reference users by ID (e.g. who a resource is shared
// with) without an N+1 lookup.
func (a *Service) GetUsersByIDs(ctx context.Context, ids []string) ([]user.User, error) {
	users, err := a.users.GetByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("app: get users by ids: %w", err)
	}
	return users, nil
}

// ListUsers returns a page of accounts, newest first, starting after cursor.
// limit is clamped to [1, Config.MaxUserPageSize]. Intended for admin
// user-management screens using next-page navigation.
func (a *Service) ListUsers(ctx context.Context, limit int, after user.Cursor) ([]user.User, error) {
	users, err := a.users.List(ctx, a.clampUserLimit(limit), after)
	if err != nil {
		return nil, fmt.Errorf("app: list users: %w", err)
	}
	return users, nil
}

// ListUsersFiltered is ListUsers narrowed by filter: the zero value is every
// non-deleted account, Status keeps one lifecycle state, and ExpiredSuspensions
// keeps the suspended accounts whose end has passed (the rows
// ReactivateExpired lifts), ignoring Status. limit is clamped like ListUsers.
// It returns auth.ErrUnsupported when the configured Accounts cannot filter.
func (a *Service) ListUsersFiltered(
	ctx context.Context, filter user.ListFilter, limit int, after user.Cursor,
) ([]user.User, error) {
	lister, ok := a.users.(user.FilteredLister)
	if !ok {
		return nil, auth.ErrUnsupported
	}
	found, err := lister.ListFiltered(ctx, filter, a.clampUserLimit(limit), after)
	if err != nil {
		if errors.Is(err, user.ErrUnsupported) {
			return nil, auth.ErrUnsupported
		}
		return nil, fmt.Errorf("app: list users filtered: %w", err)
	}
	return found, nil
}

// CountUsers returns the total number of non-deleted accounts.
func (a *Service) CountUsers(ctx context.Context) (int, error) {
	count, err := a.users.Count(ctx)
	if err != nil {
		return 0, fmt.Errorf("app: count users: %w", err)
	}
	return count, nil
}

// SearchUsersByEmail returns accounts whose email starts with prefix
// (case-insensitive), capped at Config.MaxUserSearchResults. Intended for
// "share with" autocompletes. An empty prefix returns the first page of users
// by email.
func (a *Service) SearchUsersByEmail(ctx context.Context, prefix string) ([]user.User, error) {
	users, err := a.users.SearchByEmail(ctx, prefix, a.cfg.MaxUserSearchResults)
	if err != nil {
		return nil, fmt.Errorf("app: search users by email: %w", err)
	}
	return users, nil
}

// CreateUser provisions a new account on behalf of an administrator. Unlike
// Register, the account is created already verified (active) and no confirmation
// email is sent, because an admin is asserting the address on the user's behalf.
// Returns user.ErrEmailTaken when the address is already in use, or a password
// policy error when the password is too weak. Assign roles afterward with
// AssignRoleToUser.
func (a *Service) CreateUser(ctx context.Context, emailAddr, password, name string) (user.User, error) {
	if err := a.checkNewPassword(ctx, password, emailAddr, name); err != nil {
		return user.User{}, fmt.Errorf("app: create user: validate password: %w", err)
	}
	hash, err := a.authn.HashPassword(password)
	if err != nil {
		return user.User{}, fmt.Errorf("app: create user: hash password: %w", err)
	}

	em, err := user.NewEmail(emailAddr)
	if err != nil {
		return user.User{}, fmt.Errorf("app: create user: invalid email: %w", err)
	}

	var u user.User
	err = a.withinTx(ctx, func(ctx context.Context) error {
		created, createErr := a.users.Create(ctx, em, hash, name)
		if createErr != nil {
			return fmt.Errorf("create: %w", createErr)
		}
		u = created
		if err := a.users.MarkVerified(ctx, u.ID); err != nil {
			return fmt.Errorf("mark verified: %w", err)
		}

		return a.appendEvent(ctx, EventUserRegistered, u.ID, eventPayload{UserID: u.ID})
	})
	if err != nil {
		return user.User{}, fmt.Errorf("app: create user: %w", err)
	}
	u.Status = user.StatusActive

	return u, nil
}

// UpdateUserName changes a user's display name. Administrative counterpart to a
// user's own profile update.
func (a *Service) UpdateUserName(ctx context.Context, userID, name string) error {
	if err := a.users.UpdateProfile(ctx, userID, name); err != nil {
		return fmt.Errorf("app: update user name: %w", err)
	}
	return nil
}

// AdminDeleteUser soft-deletes an account without requiring the user's password,
// revoking all sessions and personal access tokens first and then scrubbing PII.
// A failed revocation leaves the account intact so the call can be retried.
// This is the administrative counterpart to DeleteAccount (which a user calls on
// themselves with their password). Returns user.ErrNotFound for a missing or
// already-deleted account.
//
// With Config.ProtectLastAdmin, deleting the last active admin returns
// ErrLastAdmin (best-effort, see Config.ProtectLastAdmin).
func (a *Service) AdminDeleteUser(ctx context.Context, userID string) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: admin delete user: %w", err)
	}
	return a.eraseAccount(ctx, u, "app: admin delete user", true)
}

// clampUserLimit returns n bounded to [1, Config.MaxUserPageSize], defaulting
// to DefaultUserPageSize when n is non-positive.
func (a *Service) clampUserLimit(n int) int {
	if n <= 0 {
		n = DefaultUserPageSize
	}
	if n > a.cfg.MaxUserPageSize {
		return a.cfg.MaxUserPageSize
	}
	return n
}
