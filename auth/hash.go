package auth

// PasswordHasher hashes and verifies plain-text passwords.
// The hashing algorithm (bcrypt, argon2) and its cost factor are adapter
// concerns; the domain only calls these three methods.
//
// The adapter in auth/password/ implements this interface using bcrypt;
// auth/argon2id implements it with Argon2id and verifies bcrypt hashes too, so
// a deployment can move from one to the other as users sign in.
type PasswordHasher interface {
	// Hash derives a new hash from the plain-text password.
	// The returned string is suitable for storage in the users table.
	Hash(plain string) (string, error)

	// Verify checks plain against a previously stored hash.
	// Returns ErrInvalidCredentials on mismatch; nil on success.
	Verify(plain, hash string) error

	// NeedsRehash reports whether the stored hash was produced at a lower
	// cost factor than the current adapter configuration. When true, the
	// caller should silently upgrade the hash on the next successful login.
	NeedsRehash(hash string) bool
}

// PasswordLengthLimiter is an OPTIONAL capability of a PasswordHasher: the
// longest password, in bytes, it hashes faithfully. A hasher without it is
// treated as bcrypt, which ignores everything past 72 bytes (MaxPasswordBytes).
// The Service refuses a longer password with ErrPasswordTooLong instead of
// letting two different passwords share a hash.
type PasswordLengthLimiter interface {
	// MaxPasswordBytes is the longest accepted password, in bytes of its UTF-8
	// encoding.
	MaxPasswordBytes() int
}
