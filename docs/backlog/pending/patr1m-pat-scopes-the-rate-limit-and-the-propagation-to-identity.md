---
title: 'PAT scopes: the rate limit and the propagation to `identitygin`, `contracts` and the client'
priority: p3
section: identity
topics:
    - identity
---

The library side of the PAT scopes shipped (see the closed item). What is left:

- ~~**The per-token rate limit.**~~ Done: `rate_limit_per_minute` (migration 055), `CreatePATSpec.RateLimit`,
  `Config.PATRateLimiter`, `pat.ErrRateLimited`, `identity.NewMemoryPATLimiter`, and the store conformance case. A deployment with
  several replicas passes `ratelimit/valkey` through `WithPATRateLimiter`; the transport maps `pat.ErrRateLimited` to 429.
- ~~**`identitygin` enforcement.**~~ Done (`identitygin` v0.8.0): `RequirePermissionWith` refuses a credential whose
  `claims.Scopes` do not include the required code.
- ~~**`contracts` and `identityclient`.**~~ Done (`contracts` v0.30.0, `identityclient` v0.13.1): `permissions` on
  `CreatePATRequest`/`PersonalAccessToken`, `scopes` on `Claims`, `CreatePATWithPermissions`, and both mapped back.
  (`identityclient` v0.13.0 published without the code: it only moved versions; v0.13.1 carries it.)
- ~~**identity-service's PAT RPC.**~~ Done: it forwards `permissions`, returns them on the record and on the claims, and answers 422
  for a code the owner does not hold.
- ~~**The consumers' PAT endpoints.**~~ Done: `ralvagym` (`POST /auth/pats`) and `finance-platform` (`POST /me/pats`) take
  `permissions`, pass them to identity and return them, with the schemas regenerated.
- **What is left**: identity-service's console cannot offer the picker yet; the API already accepts `permissions`.

change: [PAT permission scopes](../../changes/2026-11-02-pat-permission-scopes.md)
