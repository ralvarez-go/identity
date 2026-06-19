package auth

// PasswordHasher hashes and verifies plain-text passwords.
// The hashing algorithm (bcrypt, argon2) and its cost factor are adapter
// concerns; the domain only calls these three methods.
//
// The adapter in auth/password/ implements this interface using bcrypt.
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
