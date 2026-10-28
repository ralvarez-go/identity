---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-password-policy.md, backlog/identity.md]
---

# A password cannot contain the account's identity

## Why

The password policy could refuse a breached password (`auth/hibp`) and the application's own
words (`auth/denylist`), but not the most obvious weak choice of all: the user's own address, its
local part or their name. The [password policy change](2026-10-27-password-policy.md) left it as a
follow-up, and it is the kind of check every consumer would otherwise reimplement.

## What changed

- `checkNewPassword` now takes the account's email and name and runs the identity check after the
  length rules and before the external policies (so the cheap check runs before a network one).
  It applies everywhere a password is set: `Register`, `CreateUser`, `ChangePassword`,
  `ResetPassword` and `EnsureAdmin`.
- The rule: the password may not contain the email, its local part, the name, or a word of either
  at least `MinIdentityFragmentLen` (4) characters long. Case and accents are folded, so
  "Ana Pérez" is refused by `anaperez`, `Aná-Pérez` and `ANAPEREZ`. A three-letter name ("Ana") is
  deliberately not checked: it matches ordinary words by accident.
- The refusal is `auth.ErrPasswordDenied`, which `identitygin` already maps to 422; the message
  says the password contains the email or name.
- `ResetPassword` knows no account before it consumes the one-time token, so the identity check
  runs after consumption: a refused password burns the link and the user requests another. The
  length and external policies still run before consumption, so a typo does not burn it.
- Tests: the email, its local part, the name with and without accents, a clean password, a
  three-letter name left alone, and the `ChangePassword`, `CreateUser` and `ResetPassword` paths.
- The live Have I Been Pwned check: `auth/hibp` gained `TestChecker_LiveAPI`, guarded by
  `HIBP_LIVE=1`, which queries the public API once. It passed on 2026-10-28 (0.32 s): `password`
  is refused and a random value is accepted. The rest of the suite stays offline and
  deterministic.

## Impact and migration

**Behaviour change.** New passwords are refused; existing ones keep working, because login never
validates the policy and the rehash-on-login only rehashes the same plain text. A test or a
consumer that sets a password containing the account's email or name (for example a demo account
`ana@example.com` with `ana-password`) now gets `ErrPasswordDenied`; use a neutral value. The
change is in the release notes so a consumer can prepare its fixtures and its 422 message.

The live check is opt-in and manual: it needs network access and sends only five characters of a
SHA-1, as the adapter always does. Run it with `HIBP_LIVE=1 go test ./auth/hibp -run LiveAPI` when
`hibp` is in use; it is skipped in CI and in the normal suite.

## Not included

- Checking an already-set password against the breach list at login: it still needs a decision
  (a synchronous lookup or an asynchronous flag that forces a change, the latter with a schema
  change). It remains in the backlog.
- Folding leetspeak or keyboard walks: the denylist and the breach list cover those better than a
  substring rule would.
- A configurable minimum fragment length: `MinIdentityFragmentLen` is a documented constant; a
  deployment that wants a stricter rule can add its own `auth.PasswordPolicy`.
