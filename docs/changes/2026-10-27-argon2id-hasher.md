---
status: done
project: identity
date: 2026-10-27
related: [changes/2026-10-27-password-policy.md, backlog/identity.md]
---

# Argon2id password hasher

## Why

bcrypt uses a few KiB of memory, so a stolen hash table is cheap to attack with GPUs, and it
ignores everything past 72 bytes, so identity capped passwords at 72 bytes to avoid two
different long passwords sharing a hash. Argon2id is memory-hard and has no such cap. The
consumers should be able to move to it without a migration step.

## What changed

- `auth/argon2id`: an `auth.PasswordHasher` using Argon2id in the PHC string format. The
  parameters default to OWASP's first recommendation (19 MiB, 2 passes, 1 lane, 16-byte salt,
  32-byte key) and are all configuration. A hash records its own parameters, so `Verify` uses
  the ones it was made with and raising the configured cost later does not invalidate anything.
  Stored parameters are bounded when parsed, so a corrupt hash cannot make `Verify` spend
  unbounded memory or time.
- **bcrypt hashes verify too**, and `NeedsRehash` reports them (and any Argon2id hash made with
  lower memory, passes, lanes, salt or key). identity already re-hashes a password with the
  current hasher after a successful login, so a bcrypt user ends up with an Argon2id hash the
  next time they sign in. Nothing is migrated in bulk.
- `Config.MaxConcurrent` bounds the hashes and verifications running at once (default
  `GOMAXPROCS`); a further caller waits for a slot. Each takes `MemoryKiB` of RAM, so size
  `MaxConcurrent × MemoryKiB` for the process. The login attempt limit still applies first.
- `auth.PasswordLengthLimiter`, an optional capability of a hasher: the longest password it
  hashes faithfully. `auth.Service` uses it for `HashPassword` and `ValidatePasswordPolicy`;
  without it the cap stays `auth.MaxPasswordBytes` (72), so bcrypt deployments are unchanged.
  `argon2id` allows 1024 bytes by default (`MaxPasswordBytes`), because an unbounded value
  would let a request choose how much to hash.
- `identitytest.WithHasher` swaps the in-memory test service's hasher.

## Impact and migration

Additive and opt-in: nothing changes until a consumer passes `argon2id.New(...)` as
`Deps.Hasher`. To move a deployment, switch the hasher; existing bcrypt users keep signing in
and are upgraded on that sign-in. A user who has not signed in keeps a bcrypt hash, so the
module must keep verifying bcrypt until none are left (the package does).

The cap rises only for new passwords. Going back to bcrypt after users set a password longer
than 72 bytes would lock them out of it, so move back only after they have changed it.

## Not included

- Making Argon2id the default hasher.
- A bulk migration or a report of how many users still have a bcrypt hash.
- A time-based tuning helper to pick parameters for a given machine.
