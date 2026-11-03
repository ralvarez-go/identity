---
title: 'PAT scopes: the rate limit and the propagation to `identitygin`, `contracts` and the client'
priority: p3
section: identity
topics:
    - identity
---

The library side of the PAT scopes shipped (see the closed item). What is left:

- **The per-token rate limit.** A budget on the token row (requests per minute, zero meaning none) and a limiter the deployment can
  share across replicas — the login limiter's Valkey one is the model. `AuthenticatePAT` applies it keyed by the PAT id and answers
  `pat.ErrRateLimited` (a 429 at the edge, never a 401). The column, the migration and the conformance case go with it.
- **`identitygin` enforcement.** `RequirePermissionWith` must refuse a credential whose `claims.Scopes` do not include the required
  code. It cannot land before identity is tagged with `Claims.Scopes`; `identitygin` pins the tagged module.
- **`contracts` and `identityclient`.** `CreatePATRequest` needs the scope list, and the claims message needs it too, or a remotely
  verified PAT loses its scopes. Then `identityclient.CreatePAT` and the service's RPC/HTTP handlers carry them, and
  `identity-service`'s console can offer the picker.

change: [PAT permission scopes](../../changes/2026-11-02-pat-permission-scopes.md)
