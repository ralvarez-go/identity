---
status: done
project: identity
date: 2026-10-27
related: [reviews/2026-10-26-better-auth-comparison.md, backlog/identity.md]
---

# Suspension with a reason and an end

## Why

`SuspendAccount` only flipped the status: nobody could say why an account was suspended, who
did it, or when it should end, and lifting a temporary suspension needed an operator or a job.
Better Auth's admin plugin keeps a ban reason and expiry; the comparison review listed it.

## What changed

- `identity.Service.SuspendAccountFor(ctx, userID, SuspendOptions{Until, Reason, By})` suspends
  with details. It revokes every credential first and applies the last-admin guard, exactly as
  `SuspendAccount` does, and on an account that is already suspended it replaces the details
  (to extend a suspension or change its reason). `SuspendAccount` is unchanged.
- `user.User.Suspension` (`At`, `Until`, `Reason`, `By`) is nil for an account that is not
  suspended and for one suspended without details. `Until` nil is open-ended. The reason is for
  administrators: login and refresh still answer a suspended account with `ErrUserInactive` and
  nothing else.
- **An elapsed suspension ends lazily.** When a sign-in or a refresh finds a suspended account
  whose `Until` has passed, it reactivates the account and carries on, so no job or scheduler is
  needed. Until something touches the account its stored status stays `suspended`; use
  `User.SuspensionExpired(now)` when listing accounts for an administrator.
- Reactivating (`ReactivateAccount`) or deleting an account drops the details. A deletion also
  scrubs the reason, which can hold personal data.
- Migration 028 adds `suspended_at`, `suspended_until`, `suspended_reason` and `suspended_by`
  to `users`, all nullable; existing rows are unaffected. The user store reads and writes them,
  and `SetStatus` clears them.
- The optional store capability `user.SuspensionFieldUpdater` (`SetSuspension`) writes status and
  details in one statement; both adapters implement it and the conformance suite covers it.
  `user.SuspensionManager` is the matching optional capability of `user.Accounts`, so a custom
  `Accounts` keeps compiling and `SuspendAccountFor` returns `auth.ErrUnsupported` for it.

## Impact and migration

Additive. Run the migration. A consumer that wants the feature calls `SuspendAccountFor` and may
show `User.Suspension` in its admin screens (`identitygin` needs nothing).

## Not included

- Impersonation, the other half of the original backlog item (still open).
- Showing the reason to the suspended user.
- A hook on suspend.
- Lifting an elapsed suspension for an account nobody signs in to; its stored status stays
  `suspended` until something reads it through the sign-in path.
