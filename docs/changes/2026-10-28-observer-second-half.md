---
status: done
project: identity
date: 2026-10-28
related: [plans/2026-10-26-better-auth-adoption.md, backlog/identity.md, changes/2026-10-28-observer.md]
---

# The observer reports the second factor and the hasher's duration

## Why

The first pass of the port left two gaps that a dashboard notices. Sizing an Argon2id deployment needs
the time the hasher takes (`MaxConcurrent` × `MemoryKiB` per process is chosen from it), and a wrong
TOTP code was reported as `invalid_credentials`, the same as a wrong password, so an operator could not
tell which step of a two-factor sign-in was failing.

## What changed

- Two outcomes for the second-factor step: `LoginTwoFAInvalid` (a wrong TOTP or backup code) and
  `LoginTwoFAExpired` (the pre-auth token is unknown or already spent). `CompleteTwoFA` maps its
  errors with `twoFAOutcome`; `Login` keeps `loginOutcome` for the first factor, and
  `LoginTwoFARequired` still marks the pending step.
- `PasswordHashObservation` with the algorithm (`argon2id`, `bcrypt` or `unknown`, read from the stored
  hash prefix), the operation (`hash` or `verify`), the outcome and the duration.
- `PasswordHashObserver`, an optional second half of the port rather than a fourth method on
  `Observer`: the three-method interface stays stable and an implementation that does not want hash
  timings ignores it. `identityotel` implements both.
- The observation is produced by an `observedHasher` decorator the root installs around
  `Deps.Hasher` when the observer implements the optional interface, so registration, password change,
  reset, rehash and every verification are covered without each use case timing the work. The
  decorator always forwards `MaxPasswordBytes`, so the hasher keeps lifting the bcrypt cap.
- The password port carries no `context.Context`, so hash observations arrive with
  `context.Background()`: `identityotel` records the metric and starts no span, which would be a new
  trace root disconnected from the sign-in that caused it.

## The adapter

`identityotel` adds `identity.password_hash.duration` (seconds) with `identity.algorithm`,
`identity.operation` and `identity.outcome`. No counter: a failed verification is already an outcome
of `identity.login.total`.

## Not included

- Audit metrics (publish failures, fallback inserts, sink lag): those belong to identity-service's
  `internal/observe`, and audit is not wired through this best-effort port.
- Step-up lockouts: `LoginLockedOut` already covers them, and the challenge is `LoginChallengeRequired`.
- Timing the policy checks around the hasher: the number is the hasher's own work on purpose.
