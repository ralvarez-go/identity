---
status: done
project: identity
date: 2026-10-27
related: [plans/2026-10-26-better-auth-adoption.md, backlog/identity.md]
---

# Session freshness: auth_time and RequireFresh

## Why

Disabling TOTP and deleting an account re-asked for the password. That works,
but it is a second credential check where the question is really "did this
user sign in recently?", and it does not survive the move to passwordless
sign-in (a passkey-only account has no password to re-ask). Better Auth models
the same need as `freshAge` over a session's age.

## What changed

- Access tokens carry the standard `auth_time` claim: the moment the user
  actually authenticated. It is omitted when zero, so tokens minted before it
  existed stay valid.
- A refresh carries the session's login time forward (from
  `SessionStartedAt`, falling back to the token's creation time) instead of
  stamping a new `auth_time`, so a long session does not look fresh forever.
- `auth.RequireFresh(claims, maxAge)` returns the new `auth.ErrStaleSession`
  when the login is older than `maxAge`. A non-positive `maxAge` disables the
  check; a missing `auth_time` fails closed.
- `identity.Service.DisableTOTPFresh(claims)` and
  `identity.Service.DeleteAccountFresh(claims)` authorize with the claims and
  act on `claims.UserID`. The password-taking `DisableTOTP` and `DeleteAccount`
  are deprecated in their favor.
- `identity.Config.FreshSessionAge` sets the limit for both methods: zero takes
  `DefaultFreshSessionAge` (15 minutes), a negative value disables the check.

## Impact and migration

Additive for tokens and callers: existing access tokens have no `auth_time`,
so the fresh methods refuse them until the user signs in again; the password
methods keep working. Consumers that switch should validate the access token
(`ValidateAccessToken`) and pass its claims, then handle
`auth.ErrStaleSession` by asking the user to re-authenticate (password, passkey
or provider) rather than by prompting for a password specifically.

## Not included

No per-action limits: both methods use `Config.FreshSessionAge`. A per-flow
limit, or one that differs per login method, can come with the OAuth flows in
phase B.

Service-account tokens carry no `auth_time`: there is no user authentication to
measure, and `RequireFresh` is for user sessions.
