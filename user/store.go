package user

import "context"

// UserStore is the persistence port for user accounts.
// Adapters live in user/postgres/.
type UserStore interface {
	// Save persists a newly created user. Returns ErrEmailTaken when the
	// email is already registered.
	Save(ctx context.Context, u User) error

	// Update persists a mutation to an existing user.
	Update(ctx context.Context, u User) error

	// FindByID retrieves a non-deleted user by primary key.
	// Returns ErrNotFound when the user does not exist or is deleted.
	FindByID(ctx context.Context, id string) (User, error)

	// FindByEmail retrieves a non-deleted user by email address.
	// Returns ErrNotFound when no match is found.
	FindByEmail(ctx context.Context, email string) (User, error)
}
