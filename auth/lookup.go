package auth

import "context"

// UserLookup is declared by auth (the consumer) and satisfied by an ACL
// adapter in internal/acl/ that wraps user.UserService.
//
// auth never imports the user package. This port is the seam that enforces
// that invariant (§3.2 of the spec). The ACL adapter translates between the
// user domain's rich User type and auth's narrow UserIdentity value object.
type UserLookup interface {
	// FindByEmail retrieves the auth view of a user by email address.
	// Returns ErrNotFound when no active user matches.
	FindByEmail(ctx context.Context, email string) (UserIdentity, error)

	// FindByID retrieves the auth view of a user by primary key.
	// Returns ErrNotFound when the user does not exist.
	FindByID(ctx context.Context, id string) (UserIdentity, error)
}
