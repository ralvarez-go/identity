package user

import "context"

// UserRecordWriter persists new users and mutations to existing ones.
type UserRecordWriter interface {
	// Save persists a newly created user. Returns ErrEmailTaken when the
	// email is already registered.
	Save(ctx context.Context, u User) error

	// Update persists a mutation to an existing user. Returns ErrEmailTaken
	// when the new email collides with another active account.
	Update(ctx context.Context, u User) error
}

// UserRecordReader retrieves individual users by identifier.
type UserRecordReader interface {
	// FindByID retrieves a non-deleted user by primary key.
	// Returns ErrNotFound when the user does not exist or is deleted.
	FindByID(ctx context.Context, id string) (User, error)

	// FindByEmail retrieves a non-deleted user by email address.
	// Returns ErrNotFound when no match is found.
	FindByEmail(ctx context.Context, email string) (User, error)

	// FindByIDs retrieves the non-deleted users whose IDs are in ids. Missing or
	// deleted IDs are simply absent from the result; order is unspecified. An
	// empty ids slice yields an empty result without querying.
	FindByIDs(ctx context.Context, ids []string) ([]User, error)
}

// UserRecordQuery browses and searches the user collection.
type UserRecordQuery interface {
	// ListUsers returns up to limit non-deleted users ordered newest-first,
	// starting after the given cursor. A zero-value cursor starts from the
	// first page.
	ListUsers(ctx context.Context, limit int, after Cursor) ([]User, error)

	// CountUsers returns the total number of non-deleted users.
	CountUsers(ctx context.Context) (int, error)

	// SearchByEmail returns non-deleted users whose email starts with the given
	// case-insensitive prefix, capped at limit.
	SearchByEmail(ctx context.Context, prefix string, limit int) ([]User, error)
}

// UserStore is the persistence port for user accounts.
// Adapters live in user/postgres/.
type UserStore interface {
	UserRecordWriter
	UserRecordReader
	UserRecordQuery
}
