---
adr: 2
status: proposed
date: 2026-10-26
project: identity
---

# An `accounts` table for federated sign-in; password and TOTP stay on `users`

## Context

Sign-in methods beyond a password (OAuth/OIDC providers, and later enterprise SSO) need a place
to record "this user is this subject at that provider". Today there is none. The credentials
live on `users`: `password_hash text NOT NULL` (migration 001) and `totp_secret`, carried
through `user.User`, `user.FieldUpdater` (`SetPasswordHash`, `SwapPasswordHash`,
`SetTOTPSecret`) and handed to `auth` as `UserIdentity` by the root `userlookup.go`.

Better Auth splits `user` from `account` and keeps the password in a `credential` account.
That is the obvious model to copy, so the question is how much of it to adopt.

Facts from the code that shape the answer:

- The empty string is already a legal "no password" value: `User.scrapePII` sets
  `PasswordHash = ""` on deletion, and a bcrypt verify against it fails. `NOT NULL` therefore
  does not block a user who signs in only through a provider.
- Password handling is a security-critical hot path with a compare-and-swap rehash
  (`SwapPasswordHash`), reset, change, lockout and timing equalisation, each with tests.
- `user` is meant to hold who a user is and no authentication logic; `auth` owns how they
  prove it. Credential columns on `users` already blur that line.
- Users are pool-scoped (`users_pool_email_active_key`, migration 021), and no query updates
  `pool_id`.

## Options considered

- **A. Full split, as Better Auth** — move password and TOTP into `accounts` rows, backfill a
  `credential` row per user. One uniform model, but rewrites the password path across `user`,
  the root and `auth` for no capability a consumer has asked for.
- **B. Federated accounts only** — add `accounts` for external identities; password and TOTP
  stay on `users`. Additive, leaves the hot path alone. Credentials live in two places.
- **C. Nothing new** — store provider links in `users` columns or a JSON blob. Fails as soon
  as one user links two providers, and cannot be unique-indexed per subject.

## Decision

Choose **B**, and keep A open as a later, separate decision.

1. Add migration 027 to the **core** schema (shared by every sign-in module, so it does not
   belong to one optional slice, per [ADR 0001](0001-feature-modules-own-slice-ports-and-migrations.md)):
   `accounts(id, user_id → users, pool_id, provider, subject, email, email_verified, created_at,
   last_used_at, sealed_tokens)`, unique on `(pool_id, provider, subject)` and indexed on
   `user_id`. `pool_id` is copied from the user, so a provider subject can sign in separately
   in two pools.
2. `auth` owns it: port `auth.AccountStore`, adapter in `auth/postgres`, queries through
   sqlc. `auth` still never imports `user`; the existing `UserLookup` seam is unchanged.
3. Provider tokens are not stored unless a consumer enables it. When stored they are sealed
   with the existing `auth.SecretBox`, in the `enc:v1:` form already used for TOTP secrets.
4. "Has a password" is `PasswordHash != ""`. `auth` gains a sign-in-methods view over password,
   WebAuthn credentials and linked accounts. Unlinking, or deleting a credential, is refused
   when it would leave the user with no way in.
5. Linking policy, enforced in `auth`: a provider identity links to an existing user
   automatically only when the provider asserts a verified email **and** the existing user is
   `active`. If the existing user is `pending`, a provider that proves ownership of that
   address first clears the pending user's password hash and sessions, so an attacker who
   pre-registered the victim's email with a known password cannot inherit the victim's
   provider login. Any other case requires the user to be signed in and link explicitly.
6. Account deletion removes the user's accounts. Soft delete does not trigger a foreign key
   cascade, so this is an explicit step in the delete flow, not a database side effect.

## Consequences

- No change to the password, reset, change or rehash paths, and no backfill: existing users
  simply have no `accounts` rows. The migration is additive and forward-only.
- A user created through a provider has an empty password hash and can add a password later
  through the reset flow.
- Credentials stay in two places (`users` and `accounts`) until A is taken. Revisit A if a
  second capability needs a uniform model, for example several password-like credentials per
  user, or enterprise SSO that must be unlinkable like any other method.
- Every deployment gets one small, empty table, which is the cost of keeping it in core
  instead of in a module.
- The delete flow depends on `accounts` cleanup being called; it should be covered by the
  hooks work so a module's rows are removed with the user.
- Needs tests the password path already has: concurrent link of the same subject, the
  pending-user takeover case, last-method guard, and cross-pool isolation.
