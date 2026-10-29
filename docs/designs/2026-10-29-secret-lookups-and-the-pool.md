---
status: draft
project: identity
date: 2026-10-29
related: [adr/0007-resolve-the-tenant-at-the-edge.md, designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md, guides/row-level-security.md, backlog/identity.md]
---

# Which pool does a call act in? The flows that start from a secret

## Scope

Tenant isolation made every id read and write in `user` carry the pool ([change
note](../changes/2026-10-28-user-store-pool-scoped-by-id.md)), and the row-level-security policies make the
database refuse a tenant row when `app.pool_id` is unset. Both are opt-in or new, and both move one question to
the front of every request: **who decides the pool, and when?** This design answers it per flow, because the
answer is not the same for all of them, and recommends a model that needs no `SECURITY DEFINER`. It is a
decision document: nothing here changes code.

**Decided on 2026-10-29:** [ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md) accepts option A —
the deployment declares the host → application map, the edge sets the pool and the application, and the
pool is never a token claim. The rest of this document is the analysis behind it.
[Tenant resolution at the edge](2026-10-29-tenant-resolution.md) is the implementation design: which fields
come from configuration and which from the application's row.

## What is true today

Every auth flow ends in `auth.UserLookup`, which identity wires to the pool-scoped user service. `FindByEmail`
and `FindByID` both answer only for the pool on the context. So the pool must be known *before* the flow starts,
not after it finds the row:

| Flow | First secret or input | The library's first read | Pool needed before it? |
|---|---|---|---|
| Password login | email | `users` by email (`FindByEmail`) | **yes** |
| Refresh | refresh token (cookie) | `refresh_tokens` by hash, then `users` by id | yes, before the user load |
| Magic link / email code | token or code in the URL | `users` by email, then `one_time_tokens` by hash | **yes** (the email lookup) |
| Password reset / email verification | token in the URL | `one_time_tokens` by hash, then `users` by id | yes, before the user load |
| Email-change confirmation | token in the URL | `one_time_tokens` by hash, then `users` by id | yes |
| Passkey sign-in (with email) | email | `users` by email | **yes** |
| Usernameless passkey | user handle from the authenticator | `users` by id (the handle *is* the id) | **yes** |
| Backup code (second factor) | session claims | `users` by id | yes (the claims carry the user) |
| Trusted device | device cookie | `trusted_devices` by hash, then `users` by id | yes, before the user load |
| Personal access token (Bearer) | PAT in the header | `personal_access_tokens` by hash (`pat.GetByHash`) | yes, for the policies; the store itself does not filter |
| Service account (client credentials) | client ID and secret | `service_accounts` by client id | yes, for the policies |
| Impersonation | administrator's claims | `users` by id of the target | yes |
| Pool administration | operator | `user_pools`, `applications` | no (platform role) |

With the policies on and no setting, a lookup returns nothing; without the policies but with the isolation
change, it acts in the default pool. Either way a token, link or credential from another pool is answered with
`ErrNotFound`/`ErrTokenInvalid`, not with a cross-tenant read. That is the intended shape of the guarantee.

## Options

### A. The tenant comes from the request's application (recommended)

The consumer resolves the pool once per request, before any identity call, and puts it on the context
(`scope.WithPool`). The pool is a property of the application the request is for: the host (`acme.example.com`),
a path prefix, or the OAuth `client_id` the endpoint serves. Every flow above then works unchanged, usernameless
passkey included, because the handle lookup happens inside the pool.

Cost: the consumer owns a mapping host/application → pool and must set it in middleware; a mistake is a
wrong-tenant read *inside* the pool it picked, which the policies cannot catch. Mitigation: `WithRequiredPool()`
turns a missing pool into `scope.ErrNoPool` instead of a silent default, and the mapping should be derived from
`tenancy` (`GetApplicationByCode` already returns `PoolID`) rather than hand-written per deployment.

### B. A helper that resolves the pool from the application (part of A)

Ship the mapping so consumers do not write it: a middleware that reads the host or the application code, calls
`tenancy.GetApplicationByCode`, caches the answer and sets `scope.WithPool` before the routes run. That is
`identitygin` work (it has no pool handling today); it should be a route-level option, not an assumption, so a
deployment can keep its own resolver.

### C. `SECURITY DEFINER` lookups

A narrow function per secret (`refresh_tokens` by hash → pool, `personal_access_tokens` by hash → pool,
`one_time_tokens` by hash → pool, `webauthn_credentials` by handle → pool) runs as the owner and returns only
the pool. It is the only way to learn the pool *from* the secret, and it would make the flows work on a host
that serves several pools.

Cost: four functions the application must not be able to widen, an owner connection at migration time, and a
policy hole by construction — each function is a place where the tenant boundary is crossed deliberately. It
also answers a question the design has not needed to ask: a token is a bearer secret, so its holder already
authenticates as that user; learning "which pool" from it leaks nothing new. The complexity is operational, not
security.

### D. The pool travels in the token

Prefix a PAT (`pat_<pool>_…`), a refresh token or an OTT with the pool id. Then the first lookup knows the pool
without a function and without the host. Cost: every token format and every validator changes, existing tokens
need a migration or a grace period, and the prefix leaks the tenant in logs and URLs.

## Recommendation

**A, then B; keep C in reserve; do not do D.** Every deployment identity serves today is single-pool or resolves
the tenant from the host already, so A is a middleware change, not a schema one. B turns it into something the
kit ships. C is the answer only if a consumer runs several pools behind one host *and* cannot put the pool in
the host or the path; that is a question to ask before building it, not after.

Consequences if accepted:

- The upgrade notes say it plainly: after the isolation change, **every** identity call must carry a pool in a
  multi-pool deployment; a refresh or a magic link from another pool is `ErrTokenInvalid`/`ErrNotFound` until
  the consumer resolves the tenant first.
- `WithRequiredPool()` now exists on the `user`, `pat`, `serviceaccount` and `tenancy` stores (the last three
  since [the child rows carry their pool](../changes/2026-10-29-child-rows-carry-their-pool.md)), so a missing
  pool is loud; `auth` keeps its isolation in the use case and has no such option.
- The RLS guide's "not covered" item turns into "resolved by the consumer's tenant middleware".

## What is not decided here

- Whether a deployment must support several pools on one host. If yes, C or D is needed, and C is cheaper.
- Whether `identitygin` ships the resolver (B) or only documents the seam.
- The mapping's source of truth: host, application code, or a per-route option. `tenancy` has the application →
  pool edge; nothing maps a host to an application yet.
