package valkey

// This file is the Valkey key namespace: every prefix and the constructor for
// each key family live here, so a key cannot drift between its read and write
// paths and the ACL review has one place to look. Call sites build keys through
// the constructors below, never by concatenating literals.

const (
	ceremonyKeyPrefix = "ceremony:"

	preAuthKeyPrefix = "preauth:"

	totpUsedKeyPrefix = "totpused:"
	totpCodeSeparator = ":"

	permKeyPrefix = "perm:"

	// permEpochKey holds a counter bumped by InvalidateAll. Every cached entry
	// records the epoch it was written under and is ignored once the counter
	// moves on, which drops all entries without scanning the keyspace.
	permEpochKey = "permepoch"

	// permVersionKeyPrefix holds a per-user counter bumped by Invalidate, so a
	// compare-and-set started before the invalidation cannot land after it.
	permVersionKeyPrefix = "permver:"

	throttleKeyPrefix = "throttle:"

	revokedTokenPrefix = "revoked:jti:"
	revokedUserPrefix  = "revoked:user:"
	revokedUserSuffix  = ":invalid_before"

	// revokedServiceAccountPrefix keys a service account's invalidation epoch. It shares the user epoch's
	// suffix and semantics (every token issued before the instant is dead) and its own family, so an id
	// can never be read as the wrong kind of subject.
	revokedServiceAccountPrefix = "revoked:sa:"
)

// ceremonyKey is a WebAuthn ceremony record keyed by its one-time id.
func ceremonyKey(id string) string {
	return ceremonyKeyPrefix + id
}

// preAuthKey is a two-factor pre-auth token keyed by the token.
func preAuthKey(token string) string {
	return preAuthKeyPrefix + token
}

// totpReplayKey marks a (user, code) pair as used.
func totpReplayKey(userID, code string) string {
	return totpUsedKeyPrefix + userID + totpCodeSeparator + code
}

// permKey is a user's cached permission set.
func permKey(userID string) string {
	return permKeyPrefix + userID
}

// permVersionKey is a user's permission-cache version counter.
func permVersionKey(userID string) string {
	return permVersionKeyPrefix + userID
}

// throttleKey is a failure counter keyed by the throttle subject.
func throttleKey(key string) string {
	return throttleKeyPrefix + key
}

// revokedTokenKey marks one access token, by jti, revoked.
func revokedTokenKey(tokenID string) string {
	return revokedTokenPrefix + tokenID
}

// revokedUserEpochKey is a user's invalidation epoch ("sign out everywhere").
func revokedUserEpochKey(userID string) string {
	return revokedUserPrefix + userID + revokedUserSuffix
}

// revokedServiceAccountEpochKey is a service account's invalidation epoch, written on rotation and revocation.
func revokedServiceAccountEpochKey(accountID string) string {
	return revokedServiceAccountPrefix + accountID + revokedUserSuffix
}
