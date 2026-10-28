---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-28-email-normalization.md, backlog/identity.md]
---

# The email entry points canonicalize the address once

## Why

`user.NewEmail` started storing one form of the address — trimmed, composed to NFC and lower-cased — but
the use cases received the caller's raw string and passed it on: `Login` looked it up as typed (so a
trailing space was "invalid credentials" even though the lockout key already folded it), the
password-reset and resend-verification mails were addressed with the raw string, and the email-change
flow validated the address with `user.NewEmail` and then stored and mailed the raw one in
`pending_email`. The limiter keys were already safe: the lockout, step-up and email-code keys fold the
address in `auth`, and the per-flow limiter folds its subject in the root.

## What changed

`canonicalEmail` in the root returns the address in the stored form when it is well formed, and a
trimmed, lower-cased one when it is not (so a malformed login stays an invalid-credentials answer
instead of a validation error that would reveal whether the account exists). The use cases run it once,
at the boundary:

- `Login`/`LoginWithChallenge` (the canonical address reaches the hooks, the lookup, the lockout and
  step-up keys, the rehash and the breach re-check);
- `RequestPasswordReset` and `ResendVerification` (the flow key and the recipient);
- `RequestMagicLink`/`RequestEmailCode` and `FinishEmailCode`;
- `BeginWebAuthnLogin` and the admin `FindUserByEmail`;
- `requestEmailChange`, which now keeps the parsed `em.String()` for the pending column and both mails.

The limiter keys already folded the address; the point of this change is that the lookup and the mail
now agree with what the row stores, from every entry point.

## Tests

Login with `"  ANA@Example.COM "` finds the account, and five failures spread across case variants lock
the sixth attempt (one counter). An email-change request with `"  New@Example.COM "` stores
`new@example.com` in `pending_email` and mails the notice and the verification to the canonical
address. A password reset requested with a padded address mails the canonical one, and the admin lookup
finds it.

## Not included

The canonicalizer still lives in identity while the `email` kit owns `email.Address`/`NewAddress`; the
two should share it (see the backlog item), but the kit's parser is wider than an account key (display
names, quoted local parts, no TLD rule) and does not fold case, so delegating identity's validation to
it would widen what can become an account. This change keeps identity's strict validation.
