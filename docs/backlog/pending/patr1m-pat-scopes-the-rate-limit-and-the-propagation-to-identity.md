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
- **`identitygin` enforcement.** `RequirePermissionWith` must refuse a credential whose `claims.Scopes` do not include the required
  code. It cannot land before identity is tagged with `Claims.Scopes`; `identitygin` pins the tagged module (and so does
  identity-service, which is why the deployment relay is blocked on the same tag).
- **`contracts` and `identityclient`.** `CreatePATRequest` needs the scope list, and the claims message needs it too, or a remotely
  verified PAT loses its scopes. Then `identityclient.CreatePAT` and the service's RPC/HTTP handlers carry them, and
  `identity-service`'s console can offer the picker.

change: [PAT permission scopes](../../changes/2026-11-02-pat-permission-scopes.md)
