---
adr: 8
status: accepted
date: 2026-10-29
project: global
---

# Bind every credential to the application, and make multi-pool a mode

## Context

[ADR 0007](0007-resolve-the-tenant-at-the-edge.md) made the **pool** a boundary: the deployment
declares `host → application`, the application row is the only source for its code and pool, and the
pool is never a token claim. That closed routing. It did not close the **application**: the design
[multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md) found that

- `refresh_tokens`, `access_tokens`, `one_time_tokens`, `personal_access_tokens` and
  `trusted_devices` have a `pool_id` but no `app_id`, and `Refresh` mints a token for the
  **request's** application without comparing it with the session's (F1);
- `tenancy.CanEnter` and `applications.require_membership` have no caller outside `tenancy`, so any
  user of a pool enters an invite-only application (F2);
- a missing pool falls back to the default pool, and `auth` has no `WithRequiredPool` (F3);
- the audience check depends on the issuer: the older `Issuer` and the remote `Verifier` ignore the
  scope, and `IsAccessTokenActive` filters neither pool nor application (F4);
- `aud` is a **code**, unique only among live applications, so a deleted code can be reused by
  another pool's application (F5);
- `RepointApplication` leaves credentials alive (F6);
- `auth` reads rely on row-level security, and `enable.sql` uses `ENABLE` without `FORCE` (F7);
- WebAuthn has one relying party, and ceremonies are not bound to `(pool, application)` (F8, F9);
- the service-account flow lives in identity service, cannot resolve a non-default pool, and trusts
  the account row without comparing `aud` (F10);
- multi-pool is a convention, not a mode, so nothing refuses an unsafe configuration at start (F11).

The likeliest holes — a session moved between applications, a non-member entering, a forgotten
tenant, a repoint, a recycled code — need no schema change. The credential binding does. This ADR
records both: phase 0 (the mode and the token) and phase 1 (the rows and the pool settings), so the
structural change starts from a written decision rather than a migration.

## Options considered

**Credential binding.** (A) `app_id` and `shared` on the credential rows, with a composite foreign
key to `applications`, and an acceptance rule in one sentence. (B) The application inside a signed
family — impossible for the opaque, hashed tokens without a format change. (C) A `sessions` table the
tokens point to — cleaner, but a new aggregate and every token flow changes. (D) Do not bind, rely on
short TTLs and the pool — a user of two applications can still move a session between them. **A**
gives the guarantee without a new aggregate.

**Where the session policy lives.** Per application (a matrix of flags that can disagree) or on the
**pool** (one row, one decision). The pool already holds the users, the credentials and the RLS
policies, and the deployment-model rule is that applications of one pool see the same users; two
applications that must not trust each other belong to different pools. The pool decides
`session_scope` and `pat_scope_max`; a per-application `isolated` flag may only **close**, never open.

**How a multi-pool instance fails closed.** (A) A declared mode: `Config.MultiPool` /
`WithMultiPool()` makes `New` refuse a store that does not require the pool or an issuer that does
not require the application. (B) Rely on `identitygin`'s host middleware — nothing for a non-gin
consumer or a background job. (C) Strict by default in v3 — breaking now; right for v3 after A has
run for a release. **A**, with C recorded for v3.

**Which claim binds the token.** (A) `azp` (OpenID Connect Core, ID Token). (B) `client_id` (the JWT
access-token profile, RFC 9068). (C) A private `app_id` claim. Our token is an **access token**, so
**B**: each token uses the field of its own standard. The application id plays the client id in this
deployment. `azp` stays reserved for an ID token if the platform ever issues one. This **amends
ADR 0007 decision 3**, which named `azp`; an accepted ADR is not edited, so the amendment is recorded
here.

**Membership.** (A) At issue and refresh through an optional `Deps.Entry` port
(`tenancy.CanEnter`), a suspended membership cuts the session at the next rotation, and access tokens
end by TTL. (B) Also per request through a cache — one read or cache hit per request, only worth it
for a very long access TTL. (C) Revoke on change — needs A and phase 1. **A now, C after phase 1**;
B stays an option. `require_membership = false` means every user of the pool enters.

**Repointing an application.** (A) Forbid it in multi-pool; moving an application is "create a new
application, migrate the users". (B) Allow it and revoke every credential of the application. **A**:
B still moves the audience to another pool's users, and a revoked token does not undo a wrong map.

**Service-account resolution.** (A) A `SECURITY DEFINER` function; (B) a `BYPASSRLS` DSN in every
process; (C) a routing hint from the client; (D) the pool id is a **prefix of the client id**. **D**:
the client-credentials grant carries only `client_id` and the secret, the prefix is a routing hint,
and a forged prefix finds nothing because `client_id` stays globally unique. Legacy ids (no dot) are
refused in multi-pool unless `Config.AllowLegacyClientIDs`, and `identity service-accounts prefix`
moves an account to the prefixed id with a transition window (option C of the design).

**Delegated administration.** Least privilege with ceilings that only narrow downwards: the platform
decides whether a pool may ever share (`user_pools.allow_shared`, `AllowSharedScopes`), the pool
chooses within it (`session_scope`, `pat_scope_max`), an application can close further (`isolated`).
Narrowing needs the permission; widening needs the permission and a fresh session, and the platform
may require **N approvers** for widening (`N = 1` by default). The approvals live in the library's
database, not behind a consumer port, so every host enforces the same flow. The library exports the
permission codes and enforces the structural guardrails; the consumer maps permissions to roles.

## Decision

Adopt the design's 19 decisions:

1. **Session scope is a pool setting.** One account serves every application of a pool; a session is
   *isolated* (per application, the default) or *shared* (one login across the pool). Every
   credential records `app_id` and `shared`, and a credential issued by X is shared only when the
   pool's `session_scope = pool` and X is not `isolated`; Y accepts it only when its `app_id = Y`, or
   when it is shared and the pool still allows sharing and Y is not isolated.
2. **PAT scope is a creation choice within a pool ceiling** (`pat_scope_max`), with the same
   narrowing rule and the same `isolated` flag.
3. **Legacy rows:** a pool with exactly one live application gives it to its credentials; elsewhere
   the live credentials are revoked. The rows get the oldest application only to satisfy `NOT NULL`.
4. **The library owns the whole service-account lifecycle**: resolve, authenticate, issue, verify the
   caller, manage. Identity service and later hosts reuse it instead of carrying their own.
5. **A forced sign-in at deploy is accepted.** No compatibility window for tokens without
   `client_id`; `AcceptLegacyAudience` is dropped, and users sign in once.
6. **A pool administrator changes the pool settings**, through `tenancy`, audited. The call runs
   scoped to the pool, so RLS keeps the administrator inside it.
7. **The transports are separate modules:** `identityconnect` and `identitygrpc`, next to
   `identitygin`.
8. **Secret rotation takes an optional overlap** (a duration, zero by default).
9. **The service-account resolver is option D:** the pool id prefixes the client id. The library owns
   generation, parsing and `ServiceToken`; the token endpoint sends only `client_id` and the secret.
10. **Contracts stay in the shared `contracts` module** as the canonical `identity.v1`; the library
    does not import it.
11. **Three layers decide what the library builds.** Level 0 enforces an invariant and is mandatory;
    level 1 is reusable building blocks with no fixed routes; level 2 is the service's.
12. **Level 1 imposes no routes and no message types.** The route sets that exist today become a
    convenience on top.
13. **The library ships a handler only where an external standard fixes the shape** (the OAuth token
    endpoint, the JWKS document, the OAuth callbacks). Otherwise it ships the use case and the glue.
14. **`applications.isolated` narrows the pool setting; it never opens it.** An isolated application
    neither issues shared credentials nor accepts them.
15. **`identity.v1` belongs to the owner's identity service.** Nothing of it enters the library
    family: no import, no server module, no mapping.
16. **The reference layout of `identitygin` is level 0**: verified by the same suite and fail-closed,
    but **optional to mount** (confirmed 2026-10-29).
17. **Delegated administration follows S10** (confirmed 2026-10-29): ceilings narrow downwards,
    narrowing is cheap, widening needs a fresh session and optionally **N approvers**, and everything
    is audited. The approval state is the library's: migration 040 adds `pool_setting_approvals`
    (pool, operation, target, old and new value, requester, the `required_approvals` snapshot, status
    and expiry) and `pool_setting_approval_votes` (one row per approver, unique per request, carrying
    `pool_id` and pinned by a composite foreign key). `tenancy.WithRequiredApprovals(n)` is the
    platform's switch: `1` is a single approver and the default, `2` is two-person approval; the
    request snapshots `n`, the requester cannot approve their own request, and the change is applied
    once when the votes reach `n`, in the same transaction as the audit and the revokes. A rejection
    or an expiry applies nothing.
18. **`identityclient` is its own module**, like identity service; the library never depends on
    either.
19. **Legacy client ids follow option C:** an id without a pool prefix is refused in multi-pool
    unless `Config.AllowLegacyClientIDs`, and `identity service-accounts prefix` migrates it with a
    transition window.

Phase 0 (no migration) is implemented: the multi-pool mode, `client_id`-bound access tokens with
`RequireApplication`, the verifier's `ValidateAccessForApplication`, the pool filter on the active
check, the membership gate, the repoint refusal and the code tombstone, the WebAuthn router, the
transport-neutral `Classify` and the attack-matrix harness. Phase 1 is the migration: `app_id` and
`shared` on `refresh_tokens`, `access_tokens`, `one_time_tokens`, `trusted_devices` and
`personal_access_tokens`; `user_pools.session_scope`, `pat_scope_max` and `allow_shared`;
`applications.isolated`; ceremonies bound to `(pool, app)`; the backfill and the forced sign-in.

### Amendment to ADR 0007

ADR 0007 decision 3 says an access token carries the application id in `azp`. This ADR **replaces that
claim choice**:

- **Access tokens use `client_id`** (RFC 9068), the id of the client that requested the token. In this
  deployment the application id is that client id.
- **`azp` (OIDC Core) is reserved for an ID token**, if the platform ever issues one. No access token
  carries it.
- A service-account access token carries the **service account's client id** in `client_id` when
  phase 3 lands; the application remains `aud`.

Everything else in ADR 0007 (the host→application map, the application row as the source of code and
pool, the pool never being a token claim, the per-deployment signing key) stands.

## Consequences

- **A forced sign-in at deploy.** Access tokens minted before the claim change are refused; users sign
  in once. The upgrade guide and the release notes state it.
- **One migration, forward-only.** Five credential tables gain `app_id` and `shared` with a composite
  foreign key; `user_pools` and `applications` gain the policy columns. sqlc is regenerated, and every
  store and conformance suite covers the new columns. Legacy credentials of multi-application pools
  are revoked by the backfill.
- **A multi-pool instance refuses to start** with a store that does not require the pool or an issuer
  that does not require the application. A single-pool instance keeps its configuration.
- **`Refresh` may now cross applications** when the pool allows it: the new access token is minted for
  the application that serves the request, never for the one the refresh token names, and every
  application re-checks membership on its own refresh.
- **A wrong host→application map is still a wrong tenant inside the pool it names.** Deploy-time
  gates and the boot self-check reduce it; they do not remove it.
- **The library still does not import `contracts` or identity service.** The `identity.v1` servers and
  the console remain the service's; the transports are new modules with no message types.
- **The operator, the signing key and the database role are shared inside one instance.** The
  guarantee is code plus row-level security against bugs, not against the operator; customers who do
  not trust each other need separate instances.
- **Revisit at v3.** Make strict mode the default (`WithSinglePool()` to opt out) once the mode has run
  for a release, and close the delegated-administration approval model against real consumers.
