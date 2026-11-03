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
- ~~**`contracts` and `identityclient`.**~~ Done (`contracts` v0.30.0, `identityclient` v0.13.0): `permissions` on
  `CreatePATRequest`/`PersonalAccessToken`, `scopes` on `Claims`, `CreatePATWithPermissions`, and both mapped back.
- **What is left**: identity-service's PAT RPC/HTTP handler ignores the new `permissions` field (it creates with the library's
  defaults) and its console cannot offer the picker; and `ralvagym` and `finance-platform` still pin `identitygin` v0.7.0 /
  `identityclient` v0.12.0, so they do not see the scopes yet.

change: [PAT permission scopes](../../changes/2026-11-02-pat-permission-scopes.md)
