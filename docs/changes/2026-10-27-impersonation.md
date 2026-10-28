---
status: done
project: identity
date: 2026-10-27
related: [changes/2026-10-27-suspension-details.md, changes/2026-10-27-session-freshness.md, backlog/identity.md]
---

# Impersonation with an act claim

## Why

Support staff need to see an account the way its owner does. Asking for the password, or
sharing a session, leaves no record and no limit. The backlog item (from the Better Auth
comparison) asked for an administrator acting as a user, with the real actor on record.

## What changed

- `identity.Service.Impersonate(ctx, actorClaims, targetUserID, reason)` returns an
  `Impersonation` (access token, id, expiry). The token names the user as its subject and the
  administrator in the `act` claim (RFC 8693); `auth.Claims.Actor` carries it. There is **no
  refresh token**: it lives for one access-token lifetime, or until `EndImpersonation` revokes
  it. The token is validated, revoked and listed like any access token, and a verify-only
  service (`jwt.Verifier`) sees the actor too.
- **Rules built in.** The actor's session must be fresh (`auth.ErrStaleSession`) and not itself
  an impersonation (`auth.ErrImpersonated`). The target cannot be the actor or hold
  `Config.AdminRole` (`auth.ErrImpersonationDenied`), must be active (`auth.ErrUserInactive`)
  and must exist in the scoped pool (`user.ErrNotFound`). The reason is bounded
  (`MaxImpersonationReasonLen`).
- **Sensitive actions refuse it.** `auth.RequireFresh` returns `auth.ErrImpersonated` for claims
  with an Actor, so everything gated on a fresh session (`DisableTOTPFresh`,
  `DeleteAccountFresh`, `RequestEmailChangeFresh`, linking and unlinking accounts) is refused
  with no change to those methods. Impersonating again is refused too.
- **Hooks for policy and audit:** `WithBeforeImpersonate` can veto (your own policy: a support
  role, a ticket in the reason), `WithAfterImpersonate` and `WithAfterEndImpersonation` are the
  two halves of the audit record, with the actor, the target, the token id and the reason.
- `auth.ImpersonationAuthenticator` is the optional capability on the authenticator
  (`auth.Service` implements it); `identity.Service` returns `auth.ErrUnsupported` otherwise.
- `identitygin.RejectImpersonation` refuses an impersonation token on the routes identity can
  only guard by user id, and `ErrorProblem` maps the new errors (403, 403, 409).

## What identity cannot enforce

Use cases that take only a user id (`ChangePassword`, TOTP setup, passkey registration and
deletion) never see the claims, so they cannot tell an impersonation from the user. Mount
`RejectImpersonation` on those routes. A service that validates the JWT itself must read `act`
and decide for its own sensitive actions: to anything that ignores the claim the token is the
user's.

## Impact and migration

Additive. A new claim appears only on impersonation tokens; ordinary tokens are unchanged and
older verifiers ignore `act`. The in-memory auth store had a bug found while testing this
(a user with no roles was listed with every role of the application); it is fixed in a
separate commit.

## Not included

- HTTP routes to start and end an impersonation, and the front-end switch. In a cookie-based
  app the natural shape is to write the token as the access cookie and clear it to leave, which
  restores the administrator through their refresh cookie.
- A per-token lifetime shorter than the access token's.
- Marking the audit trail of the impersonated user's own actions with the actor, beyond the
  claim: `identitygin.Audit` records the authenticated user, so its record of an impersonated
  request should be given the actor as a detail.
