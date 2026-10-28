---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-password-policy.md, changes/2026-10-28-password-identity-check.md, backlog/identity.md]
---

# A stored password is re-checked in the background

## Why

`WithPasswordPolicy` refuses a weak password when it is set, and the identity check refuses one that
contains the account's email or name. Neither helps the passwords that were already stored before the
policies existed or before they were strengthened: the breach corpus grows, and a password that was
acceptable in 2024 is in it today. The leftover asked for a check at sign-in and a way to ask the user
for a change, with the synchronous-versus-asynchronous decision open. The owner chose the asynchronous
half: the sign-in must not wait for a third party's API.

## What changed

- Migration 030: `users.must_change_password` (NOT NULL, default false) and
  `users.password_rechecked_at`.
- `identity.WithPasswordRecheck(PasswordRecheckConfig{Interval, Timeout, Workers, Queue})`, off by
  default. A successful password sign-in — including one that still owes the second factor — queues a
  check of the stored password when `password_rechecked_at` is missing or older than the interval
  (30 days by default). The check runs the configured `WithPasswordPolicy` policies plus the
  identity rules, in a bounded pool (2 workers, 64 waiting, 10 s each), outside the request and after
  the response.
- A password that fails is not refused at sign-in: the account is marked (`user.User.MustChangePassword`)
  and the next sign-in carries the flag to the client (`auth.UserInfo.MustChangePassword`, and
  `must_change_password` in the `identitygin` sign-in body). Setting a new password clears it; the
  login rehash of the same one does not, since it is still the flagged password.
- A policy failure that is not a denial (the checker is down with `FailClosed`, a timeout) records
  nothing, so the next sign-in retries instead of marking a password on an outage.
- `WaitPasswordRechecks(ctx)` drains the pool during graceful shutdown, as `WaitMail` does.
- The bounded queue both use moved to `async.go`; `WaitMail` and the mail queue keep their behavior.
- Migration 030 is applied like the others; the two columns are also cleared by `SetDeleted`.

## Why the password is held

The check needs the plain text, so the job keeps it in memory from the sign-in until a worker picks it
up — a bounded, short window that is the price of not adding the policy's latency (a Have I Been Pwned
lookup, up to 2 s) to the sign-in itself. The alternative — a stored flag and an asynchronous check
that never sees the password — cannot work: the policy needs it.

## Not included

- A mail asking for the change: the flag is the signal, and the composer belongs to the application's
  flow.
- Re-checking at password change: the policy already runs there, synchronously and as a hard refusal.
- A synchronous mode: the decision above is the asynchronous one; a deployment that wants no third
  party on the login path simply does not enable it.
