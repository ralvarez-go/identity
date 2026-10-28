---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-argon2id-hasher.md, backlog/identity.md]
---

# How many password hashes are still bcrypt

## Why

Argon2id verifies a bcrypt hash and reports it through `NeedsRehash`, so a user moves to Argon2id
the next time they sign in. That made the migration self-driving but unobservable: an operator
could not tell how much of the pool had actually moved, and a release that wants to stop accepting
bcrypt (or to make Argon2id the default in v3) had no number to base the decision on. The
[Argon2id change](../changes/2026-10-27-argon2id-hasher.md) left the report as a follow-up.

## What changed

- `user.PasswordHashReport{Argon2id, Bcrypt, Other}` and the optional store capability
  `user.PasswordHashCounter` (`CountPasswordHashes`), implemented by the Postgres and in-memory
  stores. The Postgres query classifies the column with two `LIKE` counts (`'$argon2id$%'`,
  `'$2%'`) and a third for the rest; it is pool-scoped and ignores deleted accounts. `Other`
  covers the empty hash of a passkey-only account, a malformed one and a future algorithm.
- `identity.Service.PasswordHashReport(ctx) (user.PasswordHashReport, error)`, which returns
  `auth.ErrUnsupported` when the configured `Accounts` does not offer the capability, like the
  other optional surfaces.
- `user/storetest` gained a case so the two adapters cannot drift, and the root test covers the
  three classes through `identitytest`.
- No schema change, no migration and no write path: the report is read-only.

## Impact and migration

Additive. Call it from an admin screen or a scheduled job and log the counts while the pool
migrates; a bcrypt count that stops falling means nobody is signing in (the rehash is lazy) and
those accounts need a reset or a forced password change. Once the Argon2id share is where it needs
to be, the deployment can stop accepting bcrypt by replacing the hasher, which is a separate,
breaking decision.

## Manual check against the reference CLI (still in the backlog)

The tests build PHC strings with the same library, so they prove self-consistency, not
compatibility with the reference implementation. To check one by hand on a machine with the
`argon2` CLI (the `phc-winner-argon2` package):

```sh
# Generate a hash with the reference implementation (same parameters as the default).
argon2id -m 19 -t 2 -p 1 -l 32 -e <<< 'a-long-enough-password'

# Verify that auth/argon2id verifies it: paste the PHC string into a tiny program
# (or a test) that calls argon2id.Hasher.Verify with the same password.
```

The password is read from stdin, so neither the command nor the output needs to keep it. Keep the
generated PHC string out of the repository; it is a hash of a throwaway value only.

## Not included

- A CLI or an HTTP route for the report: `cmd/identity` is its own backlog item, and an admin
  screen belongs to the application.
- Counting by cost parameters instead of algorithm: `NeedsRehash` already covers the upgrade, and
  a cost histogram is only useful while tuning `MaxConcurrent`.
- Making Argon2id the default hasher: a v3 decision, not a code change in this item.
