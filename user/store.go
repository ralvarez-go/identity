package user

import "context"

// RecordWriter persists new users and mutations to existing ones.
type RecordWriter interface {
	// Save persists a newly created user. Returns ErrEmailTaken when the
	// email is already registered.
	Save(ctx context.Context, u User) error

	// Update persists a mutation to an existing user. Returns ErrEmailTaken
	// when the new email collides with another active account.
	Update(ctx context.Context, u User) error
}

// RecordReader retrieves individual users by identifier.
type RecordReader interface {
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

// RecordQuery browses and searches the user collection.
type RecordQuery interface {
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

// Store is the persistence port for user accounts.
// Adapters live in user/postgres/.
type Store interface {
	RecordWriter
	RecordReader
	RecordQuery
}

// ListFilter narrows FilteredLister. The zero value is every non-deleted user,
// which is what ListUsers returns.
type ListFilter struct {
	// Status, when set, keeps only the users in that status.
	Status Status
	// ExpiredSuspensions keeps only suspended users whose Until has passed, the
	// rows SuspensionSweeper lifts. When set, Status is ignored.
	ExpiredSuspensions bool
}

// FilteredLister is an optional Store capability: ListFiltered pages users by
// criteria ListUsers does not support (a status, an elapsed suspension). Both
// shipped stores implement it; Service implements it for Accounts and returns
// ErrUnsupported when the store does not.
type FilteredLister interface {
	// ListFiltered returns up to limit non-deleted users matching filter,
	// ordered newest first, starting after the given cursor. A zero-value cursor
	// starts from the first page.
	ListFiltered(ctx context.Context, filter ListFilter, limit int, after Cursor) ([]User, error)
}

// PasswordHashReport counts the stored password hashes of a pool by algorithm.
// Other holds the empty hash of a passkey-only account, a malformed one and any
// future algorithm.
type PasswordHashReport struct {
	Argon2id int
	Bcrypt   int
	Other    int
}

// PasswordHashCounter is an optional Store capability: how many accounts still
// hold each kind of password hash, for the migration off bcrypt. Both shipped
// stores implement it; Service implements it for Accounts and returns
// ErrUnsupported when the store does not.
type PasswordHashCounter interface {
	// CountPasswordHashes counts the non-deleted users of the pool whose
	// password_hash is Argon2id, bcrypt, or neither.
	CountPasswordHashes(ctx context.Context) (PasswordHashReport, error)
}

// PlaintextTOTPSecretCounter is an optional Store capability: how many enabled
// TOTP secrets are stored outside the enc:v<N>: sealing. A deployment without a
// SecretBox has all of them; one that adopted it after its users enrolled still
// has the old rows, and they are what it must reseal before the plaintext reader
// can go. Both shipped stores implement it; Service implements it for Accounts
// and returns ErrUnsupported when the store does not.
type PlaintextTOTPSecretCounter interface {
	// CountPlaintextTOTPSecrets counts the pool's enabled, non-empty TOTP
	// secrets that do not start with "enc:v".
	CountPlaintextTOTPSecrets(ctx context.Context) (int, error)
}

// RoleMemberCounter is an optional Store capability: how many active users hold
// a role, in one query. It reads the RBAC tables, so it lives with the users
// rather than in the auth slice; the root uses it for ProtectLastAdmin and
// falls back to scanning the user list when the store cannot count.
type RoleMemberCounter interface {
	// CountUsersWithRole returns how many active, non-deleted users hold roleID.
	CountUsersWithRole(ctx context.Context, roleID string) (int, error)
}
