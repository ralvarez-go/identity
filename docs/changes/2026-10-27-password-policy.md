---
status: done
project: identity
date: 2026-10-27
related: [reviews/2026-10-26-better-auth-comparison.md, backlog/identity.md]
---

# Password policy: breached and denied passwords

## Why

The only password rules were a minimum and a maximum length. `Password123!` passes both and is
one of the first guesses of any attacker, so a length rule alone accepts passwords that are
already in every cracking list.

## What changed

- `auth.PasswordPolicy`, an optional port: `CheckPassword(ctx, plain) error`, run after the
  length rules. `auth.PasswordPolicies` chains several and returns the first error.
  `auth.ErrPasswordBreached` and `auth.ErrPasswordDenied` are the refusals.
- `identity.WithPasswordPolicy(policies...)` registers them. They apply wherever identity sets
  a password: `Register`, `ResetPassword`, `ChangePassword`, `CreateUser` and `EnsureAdmin`.
  They never run on login, so an existing password keeps working.
- `auth/hibp`: the Have I Been Pwned Pwned Passwords range API. Only the first five characters
  of the password's SHA-1 are sent and the rest is compared locally, so neither the password
  nor its full hash leaves the process. Requests ask for padding, so the response size does not
  narrow the hash down. `Config` takes an `http.Client`, a `BaseURL` (a mirror you host), a
  `MinCount` and a `FailClosed` flag. The default timeout is two seconds.
- **An unreachable API fails open by default**: the password is accepted, a warning is logged
  and the length rules and the other policies still apply. `FailClosed` returns
  `auth.ErrUnavailable` instead. A third party's outage should not stop people signing up, and
  a deployment that prefers the other tradeoff can say so.
- `auth/denylist`: the application's own words, matched whole, and fragments matched anywhere
  (the product name). Case and surrounding spaces are ignored. It ships no list of its own;
  HIBP already knows the commonly leaked passwords.

## Impact and migration

Additive and off by default. A consumer maps `ErrPasswordBreached` and `ErrPasswordDenied`
to a 422 (`identitygin` does). The length error from `ValidatePasswordPolicy` is now wrapped
one level deeper, so its message gains a prefix; `errors.Is` is unaffected.

Calling HIBP is a network dependency on a third party: a deployment that cannot or will not
call it can host a mirror and point `BaseURL` at it.

## Not included

- Checking the password against the user's own email or name.
- Rejecting an already-set breached password at login, or forcing a change.
- A bundled list of common passwords.
