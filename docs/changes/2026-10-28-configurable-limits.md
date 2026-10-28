---
status: done
project: identity
date: 2026-10-28
related: [reviews/2026-10-26-better-auth-comparison.md, backlog/identity.md]
---

# Three more values are configurable

## Why

The configurability review left three constants that a deployment may need to change and could not:

- `DefaultBackupCodeCount` (10) was fixed while the length of a backup code was already
  configurable, so a policy that asks for more or fewer recovery codes had no way to say so.
- `MaxUserPageSize` (200) and `MaxUserSearchResults` (20) capped the admin listing and the "share
  with" autocomplete at compile time, on a module that serves several applications with different
  screen sizes.
- `permVersionTTL` (24 h) bounded the Valkey permission-cache version keys from a package constant.

The review deliberately left the TOTP period and digits, the token lengths and the minimum secret
size fixed: a change there breaks the protocol or the stored data, not just a response size.

## What changed

- `auth.Config.BackupCodeCount` — how many single-use backup codes `GenerateTOTPSetup` and
  `RegenerateBackupCodes` issue. Zero or negative keeps `DefaultBackupCodeCount` (10); the length
  stays `BackupCodeLength`.
- `identity.Config.MaxUserPageSize` and `identity.Config.MaxUserSearchResults` — the caps of
  `ListUsers`, `ListUsersFiltered` and `SearchUsersByEmail`. Zero or negative keeps the defaults
  (200 and 20). `list` is still clamped to `[1, MaxUserPageSize]`, and a non-positive `limit` still
  starts at `DefaultUserPageSize` (50). The internal page scan of `rbac.go` keeps its own batch
  size: it is not a response size.
- `authvalkey.NewPermCacheWithVersionTTL(client, ttl)` — `NewPermCache` with a custom lifetime for
  the per-user version keys, with `DefaultPermVersionTTL` (24 h) when `ttl` is not positive.
  `NewPermCache(client)` is unchanged.
- Tests: the backup-code count (custom and default), the list and search caps through
  `identitytest.WithConfig`, and the version-key TTL read back from Valkey plus the constructor
  default.

## Impact and migration

Additive and inert: every zero value keeps today's behavior, so no consumer changes anything to
stay where it is. The two `identity.Config` fields are plain settings; the `auth.Config` field
reaches `GenerateTOTPSetup` and `RegenerateBackupCodes` through the same `Config` the rest of the
auth policy uses; the Valkey constructor is opt-in. A shorter version TTL only narrows the window in
which a compare-and-set can be rejected, so keep it comfortably above one database read.

## Not included

- The TOTP period and digits, the token lengths and the minimum secret size: fixed on purpose (see
  the review).
- The backup-code length bounds and the `DefaultUserPageSize` fallback: already constants with a
  documented meaning.
- A configuration `Validate` for negative counts: a non-positive value means "keep the default" here,
  and a negative one is a typo with the same effect, not a startup failure.
