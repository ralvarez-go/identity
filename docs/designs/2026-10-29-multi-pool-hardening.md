---
status: draft
project: identity
date: 2026-10-29
related: [plans/2026-10-29-multi-pool-hardening.md, adr/0007-resolve-the-tenant-at-the-edge.md, adr/0008-bind-credentials-to-the-application.md, designs/2026-10-28-tenant-isolation-threat-model.md, designs/2026-10-29-secret-lookups-and-the-pool.md, designs/2026-10-29-deployment-and-consumption-models.md, designs/2026-10-29-tenant-resolution.md, backlog/identity.md]
---

# Multi-pool hardening: no application acts as another

## Scope

Goal: in an instance that serves several pools (model 2, or the C2 service), **no application can pass as another,
issue a credential for another pool or application, or use one issued for another**. This is a decision document:
nothing here changes code. It was written by reading the code (not by running tests) after the earlier isolation work
([threat model](2026-10-28-tenant-isolation-threat-model.md), [ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md)),
which made the **pool** a database-enforced boundary. The pool is no longer the weak point; the **application** is.

**Terminology.** This document says **pool** for the identity directory and data boundary, **application** for the
client/OIDC row, **instance** for the trust boundary, and **host map** for the host → application route. The shipped
names `identitygin.HostApplication`/`HostMap` are the names of that host map, not a business tenant. A business
tenant is an organization (the future `org/` slice) or a deployment grouping; and the auth policy (`auth.Config`) is
per instance, not per pool. Where older text says “tenant table” or “tenant row”, read a table or row that carries
`pool_id`. See the vocabulary in
[deployment and consumption models](2026-10-29-deployment-and-consumption-models.md).

## Invariants the design must give

| | Invariant |
|---|---|
| I1 | A credential (access token, refresh token, PAT, one-time token, trusted-device cookie, ceremony) works only in the **(pool, application)** it was issued for |
| I2 | A credential is issued only for the (pool, application) the caller **authenticated as**; the caller never names them |
| I3 | A missing pool or application on the context is a **refusal**, never a default |
| I4 | A user enters an application only if the application lets them (pool membership, `require_membership`) |
| I5 | Each guarantee holds in Go **and** in the database; neither relies only on the other |

## Decisions (2026-10-29)

Taken by the owner after the first version of this document; the sections below are updated to match.

1. **Session scope is a choice, set on the pool.** One account serves every application of a pool. What varies is the
   session: *isolated* (a separate session per application, the default) or *shared* (one login across the
   applications of the pool). The pool is the unit of trust, so the setting lives on `user_pools`. See S1.
2. **PAT scope is a choice too**, made at creation within a ceiling the pool sets. See S1.
3. **Legacy rows:** a pool with exactly one application gives it to its existing credentials; the rest are revoked.
4. **The library owns the whole service-account lifecycle** (resolve, authenticate, issue, verify the caller, manage),
   so identity-service and any later host reuse it instead of carrying their own. See S8.
5. **A forced sign-in at deploy is accepted.** No compatibility window for tokens without `client_id`
   (`AcceptLegacyAudience` is dropped).
6. **Who changes the pool settings: a pool administrator**, through `tenancy`, audited (the consumer decides which of its
   roles may call it). Because the call runs scoped to the pool, RLS already keeps that administrator inside it.
7. **Transports are separate modules:** `identityconnect` and `identitygrpc`, next to `identitygin` (see S8).
8. **Secret rotation takes an optional overlap** (a duration, zero by default), see S8.
9. **The service-account resolver is option D of S8:** the pool id is the prefix of the client id. The library owns it end
   to end (generation, parsing, `ServiceToken`) and the token endpoint sends nothing but `client_id` and the secret.
10. **Contracts stay in the shared `contracts` module** as the canonical `identity.v1`; see "Contracts" below.
11. **Three layers** decide what the library builds (see "Layers"): level 0 is whatever enforces an invariant, and is
    mandatory; level 1 is reusable building blocks, never a fixed set of routes; level 2 is the service's.
12. **Level 1 imposes no routes and no message types.** The library offers use cases, middleware, interceptors and helpers;
    the service chooses the paths, the services it exposes and the shape of its API. The route sets that exist today
    become a convenience on top.
13. **The library ships a handler only where an external standard fixes the shape** (the OAuth token endpoint, the JWKS
    document, the OAuth callbacks). Otherwise it ships the use case and the glue, and the service owns its request and
    response models. **The library does not import `contracts`.**
14. **A per-application flag `isolated` narrows the pool setting**: it can only close, never open. An isolated application
    neither issues shared credentials nor accepts them. See S1.
15. **`identity.v1` belongs to the owner's identity service**, built on the library. Nothing of it enters the library family:
    no import, no server module, no mapping. A host that wants it writes or copies its own.
16. **The reference layout of `identitygin` is part of level 0**: verified by the same suite and fail-closed, though mounting
    it stays optional (to confirm, see the open questions).
17. **Delegated administration follows S10**: ceilings that only narrow downwards, narrowing cheap and widening costly,
    structural guardrails in the library (confirmed 2026-10-29, with an optional platform-wide two-person approval for
    widening).
18. **`identityclient` is its own module**, like identity-service: neither is part of the library, both are versioned on their
    own and stay where they are. The library never depends on either.
19. **Legacy client ids follow option C of S8**: an id without a pool prefix is refused in multi-pool mode unless
    `Config.AllowLegacyClientIDs`, and `identity service-accounts prefix` moves an account to the prefixed id with a transition
    window in which the old one still works.

## What is already good

- `user`, `pat`, `serviceaccount` and `tenancy` stores filter every read and write by the pool; `WithRequiredPool()` exists.
- All 18 pool-scoped tables carry `pool_id`, pinned to the parent by a composite foreign key; the RLS policies are one equality.
- `KeyedIssuer` writes `aud = application code` and, when the context carries an application, requires it back.
- The permission cache key includes the application; lockouts, flow limits and audit are per pool.
- The `identitygin` host-map middleware (`HostMap.Middleware`) refuses an undeclared host.
- identity-service derives the application and pool of a C2 caller **from its service-account token**, never from a
  parameter (`transport/callerauth`): the right shape for I2.

## Findings (verified in code)

| # | Finding | Evidence | Breaks |
|---|---|---|---|
| F1 | **Credentials are not bound to an application.** `refresh_tokens`, `access_tokens`, `one_time_tokens`, `personal_access_tokens` and `trusted_devices` have a `pool_id` but no `app_id`. `Refresh` mints the new access token for the **request's** application and never compares it with the one the session was opened in. A refresh token from application X, presented at the host of application Y of the same pool, yields a token with `aud = Y` | `auth/service_tokens.go` (`Refresh`), `auth/auth.go` (`RefreshToken`), migration 002 | I1 |
| F2 | **Membership is never enforced.** `tenancy.CanEnter` and `applications.require_membership` have no caller outside `tenancy`. Any user of the pool signs in to an invite-only application | grep: no reference outside `tenancy/` | I4 |
| F3 | **The pool fails open to the default pool.** `scope.PoolSetting` always returns a value (`Pool(ctx)` falls back to `DefaultPoolID`), and the `auth` store has no `WithRequiredPool`. With RLS on and a forgotten middleware, `auth` runs in the default pool instead of finding nothing | `scope/scope.go`, `auth/postgres/store.go:44` | I3 |
| F4 | **The audience check depends on the issuer.** `KeyedIssuer` reads `scope.ApplicationCode`; the older `Issuer` and the remote `Verifier` do not read `scope`. Without an application on the context the check silently falls back to the deployment-wide audience. `IsAccessTokenActive` looks up the `jti` with no pool or application filter, so a replay is stopped by the audience or by RLS, not by the query | `auth/jwt/keyed.go:204,228`, `issuer.go`, `verifier.go`, `auth/postgres/queries/is_active_access_token.sql` | I1, I3, I5 |
| F5 | **`aud` is a recyclable code.** It is unique only among live applications; a deleted code can be taken by an application of another pool. No `client_id` with the application id | ADR 0007 fact 2, `applications_code_active_idx` | I1 |
| F6 | **`RepointApplication` leaves credentials alive.** It drops memberships but not tokens; a token with the same `aud` now points at another pool's users | `tenancy/service.go:235` | I1 |
| F7 | **`auth` reads are filtered only by RLS.** `FindRefreshTokenByHash`, `ListSessionsByUser`, `GetPermissionsForUser`... have no pool in the SQL; RLS is opt-in and `enable.sql` uses `ENABLE` without `FORCE` (the application role must not own the tables). The memory adapter of `auth` does not model pools | backlog "Tenant isolation, rest of the plan", `migrations/rls/enable.sql` | I5 |
| F8 | **WebAuthn has one relying party.** `ContextWebAuthnPort` (a relying party per application) exists as an optional port, but no implementation ships; `auth/webauthn.Adapter` takes one `RPID` and one origin list | `auth/webauthn_ctx.go`, `auth/webauthn/adapter.go` | I1 |
| F9 | **Ceremonies are not bound to (pool, application).** `PreAuthStore` maps a token to a user id only; the OAuth ceremony payload, the WebAuthn ceremony and the one-time token record neither. Today the pool-scoped user lookup rejects a cross-pool completion, but nothing rejects a cross-**application** one inside a pool (and F2 would not catch it either) | `auth/preauth.go`, `oauth.go` (`oauthCeremony`) | I1 |
| F10 | **The service-account flow lives outside the library, and it cannot resolve a pool.** The library's `serviceaccount.Service` (create, authenticate, rotate, revoke, list) is wired by no `identity` entry point. identity-service wraps it and adds `ClientCredentials`, the token issue and `callerauth`, but it calls `Authenticate` with no pool on the context, and the store filters by the context's pool (migration 036): as far as I read, it authenticates accounts of the default pool only. `callerauth` verifies signature and expiry, then trusts the account row, and does not compare `aud` with the account's application | `serviceaccount/service.go:74`, `identity-service/backend/identity/library/serviceaccounts.go`, `transport/callerauth` | I2, and a latent break for any non-default pool |
| F11 | **Multi-pool is a convention, not a mode.** Nothing says "this instance is multi-pool", so nothing can refuse an unsafe configuration at start | `cmd/identity validate` checks DSN, migrations, keys | I3, I5 |

Not a finding, checked: `Impersonate` loads the target through the pool-scoped lookup, so an administrator cannot
impersonate across pools; a `preauth` token from another pool fails at the lookup.

## Corrections from phase 0 (2026-10-29)

Implementation re-checked the claims this document relies on and changed three details:

- **F7 and F10 hold as written.** `migrations/rls/enable.sql` uses `ENABLE ROW LEVEL SECURITY` and no `FORCE`,
  and identity-service calls `serviceaccount.Authenticate` with the request context, which carries no pool, so it
  authenticates the default pool only.
- **Access tokens use `client_id` (RFC 9068), not `azp` (2026-10-29, after phase 0).** Each token uses the field of
  its own standard: the access-token profile names the client with `client_id`, while `azp` belongs to the OpenID
  Connect ID Token. The application id plays the client id in this deployment, so the claim carries
  `scope.ApplicationID`. ADR 0007 decision 3 named `azp`; it is an accepted ADR and is not edited, so **ADR 0008
  amends it** (accepted 2026-10-29).
- **L0-3: the method that binds both halves is `jwt.Verifier.ValidateAccessForApplication`.** `ValidateAccessFor`
  already existed and checked only the audience; its contract is kept (it checks `client_id` when the context carries an
  application), and the new method names the audience and the application id explicitly. The JWKS cache it needs
  already exists (`jwt.JWKSClient`).
- **The pool filter of `IsAccessTokenActive` is phase 0, not phase 1.** It needs no column; only the application
  half waits for (`app_id`). The matrix row "application deleted, code reused in another pool, old token
  presented" also turns green in phase 0, because `client_id` and the tombstone do not depend on the migration.
- **The membership gate is called in one place.** `auth.Service.IssueTokenPair` is the end of every sign-in flow
  (password, 2FA completion, OAuth, passkey, magic link, email code) and `Refresh` checks again; a per-flow call
  would duplicate the same check seven times. A checker error is joined into `auth.ErrNotMember` and therefore
  **fails closed**: a lookup the checker cannot complete is a refusal, not an outage.
- `auth.ErrSharedScopeDenied` is defined in phase 0 so `Classify` is complete, and is used only by phase 1.
- **Phase 1 is implemented as ADR 0008:** migration 040, the five credential bindings, the pool settings,
  the two approval tables and `WithRequiredApprovals(n)`, the PAT scope, the scoped ceremonies, and the
  `CredentialRevoker` port. The concrete revoker over the auth/PAT stores, the end-to-end ceremony rows of
  the matrix and the one-transaction approval apply are the phase-1 residuals, done on 2026-10-29 (see the
  phase-1 residuals change note).
- **Migration 041 extends the Postgres `ott_kind` enum** with `magic_link` and `email_code`. The
  library already defined `auth.OTTMagicLink` and `auth.OTTEmailCode`, and the memory stores accepted
  them, but the Postgres enum had only the three original values and rejected the rows (`SQLSTATE
  22P02`). The migration is forward-only (`ALTER TYPE ... ADD VALUE`), and the matrix now uses a real
  magic link for the OTT row.
- The design's matrix runs on memory and Postgres through `identitytest.NewMultiPool` and
  `NewMultiPoolPostgres`; the test database does not enable the policies, so "RLS on" in the harness proves the
  Go-side filters with the setting applied, not the database half (phase 2 owns `FORCE` and the role checks).

## Solutions, by problem

### S1. Bind credentials to the application, with a scope you choose (F1, F9)

Every credential row records the application that issued it. Whether another application of the pool may accept it
is a policy of the applications, not an accident.

| Option | What | Closes | Cost |
|---|---|---|---|
| **A. `app_id` + `shared` on the credential rows** (chosen) | A forward-only migration adds `app_id uuid NOT NULL` and `shared boolean NOT NULL DEFAULT false` to `refresh_tokens`, `access_tokens`, `one_time_tokens`, `trusted_devices` and `personal_access_tokens`, with a composite FK `(app_id, pool_id) -> applications`. A credential is accepted at application Y when `row.app_id = Y`, or `row.shared` and Y itself allows shared sessions | F1, part of F9 | Medium: 5 tables, store and sqlc changes, the backfill |
| B. Application in a signed family | Impossible for the opaque, hashed tokens without a format change | | |
| C. A `sessions` table the tokens point to | Cleaner model, one place to bind and revoke | F1 | High: new aggregate, every token flow changes |
| D. Do not bind; rely on S2 and short TTLs | A user of two applications can move a session between them | nothing | Zero, and the hole stays |

**The policy lives on the pool row** (names provisional), changed through `tenancy` by the pool's administrator:

| Column of `user_pools` | Values | Meaning |
|---|---|---|
| `session_scope` | `application` (default) / `pool` | `application`: a session is accepted only by the application that issued it. `pool`: a session issued in any application of the pool is marked `shared` and any other application of the pool accepts it at refresh |
| `pat_scope_max` | `application` (default) / `pool` | The widest scope a PAT created in this pool may have |

The pool is already the unit that holds the users, the credentials and the RLS policies, and the rule of the deployment
models is that applications of one pool see the same users; trust between them is therefore a property of the pool, set in
one place, not a matrix of per-application flags that can disagree. Two applications that must not trust each other belong
to **different pools** (and so to different accounts), or to different instances.

The cases:
1. **One account, separate sessions** (the default): signing in to X and to Y are two sessions, listed and revoked per application.
2. **One login for several applications**: `session_scope = pool`. A session started at X refreshes at Y (the new access
   token is minted for Y, `aud` and `client_id` = Y, after Y's own `CanEnter` check).
3. **A console that must stay isolated inside a shared pool**: `applications.isolated = true`. An isolated application issues
   credentials with `shared = false` and accepts only its own, whatever the pool says. The flag is **narrowing-only**: it can
   close what the pool opened, never open what the pool closed.

The full rule, so it is one sentence in the code: a credential issued by application X is `shared` when the pool's
`session_scope` is `pool` **and** X is not `isolated`; application Y accepts a credential when `row.app_id = Y`, or when it is
`shared` **and** the pool's scope is still `pool` **and** Y is not `isolated`. Setting `isolated` on an application revokes the
shared credentials it issued. PATs follow the same flag and the `pat_scope_max` ceiling.

PATs follow the same rule at creation: `CreatePAT(..., scope)` takes `application` (default) or `pool`, and `pool` is refused
unless the pool's `pat_scope_max = pool`.

Rules that keep the choice safe:
- The scope is **fixed at issue time** (the `shared` bit); a pool changing from `application` to `pool` does not widen
  existing sessions.
- Changing the pool from `pool` to `application` **revokes the shared credentials** of the pool. Refusing them at the
  check would not be enough: switching back would bring unexpired ones back to life.
- An access token is **always minted for the application that serves the request** (`aud` and `client_id`), so sharing a session
  never lets one application's token be accepted by another; only the refresh step crosses.
- Sharing never skips S2: every application re-checks membership on its own refresh.
- A deployment-wide switch (`Config.AllowSharedScopes`, default off in multi-pool mode) lets an operator forbid `pool`
  scopes whatever the rows say, so a mistaken edit of a pool row cannot open them.
- Every change of a pool setting is an audit event with the actor and the old and new value.
- The pool's setting is read at refresh (one row of `user_pools`, readable under its own policy), not at every request:
  access tokens are per application and need no lookup.

**Backfill and the forced sign-in** (decisions 3 and 5): a pool with exactly one live application gives that application
to its credential rows (`shared = false`); in any other pool the live credentials are revoked and the rows get the pool's
oldest application only to satisfy `NOT NULL`. Access tokens carry no `client_id` and are refused from the first request after
deploy. Users sign in once.

**Ceremonies (F9)**: the pre-auth value becomes `{user_id, app_id}`; the OAuth, WebAuthn and magic-link ceremonies carry
`(pool, app)` in their payload and compare both on completion; a ceremony begun in a pool with `session_scope = pool` may
complete in another application of it; otherwise only in the application that began it.

### S2. Enforce membership (F2)

| Option | What | Cost |
|---|---|---|
| **A. At issue and refresh** (recommended) | An optional `Deps.Entry` port (`tenancy.CanEnter`) is called by login, 2FA completion, OAuth, passkey, magic link, email code and **refresh**. A suspended membership is cut at the next refresh; access tokens end by TTL | Low; additive; depends on the port, not on `tenancy` |
| B. Also per request | Check membership in `ValidateAccess` through a cache with an epoch | One more read or cache hit per request; only worth it for a very long access TTL |
| C. Revoke on change | Suspend or revoke a membership revokes the user's credentials of that application (needs S1-A) | Closes the TTL window; low once S1 exists |

Recommended: A now, C after S1. When `require_membership = false` every user of the pool enters; say so in the guide.

### S3. Fail closed (F3, F11)

| Option | What | Cost |
|---|---|---|
| **A. A multi-pool mode** (recommended) | `Config.MultiPool` (or `identity.WithMultiPool()`): `scope.PoolSetting` gets a strict variant that reports `ok=false` without a pool; the `auth` store gains `WithRequiredPool()`; `KeyedIssuer` gets `RequireApplication()` so `IssueAccess` and `ValidateAccess` return `scope.ErrNoApplication` without one. `New` rejects a multi-pool config that leaves any of these off | Low; additive |
| B. Rely on `identitygin` | The middleware already refuses an unknown host | Does nothing for a non-gin consumer or a background job |
| C. Strict by default in v3 | Required pool and application unless `WithSinglePool()` | Breaking; right for v3 once A has run for a release |

### S4. Make the validation port enforce the application and the pool (F4, F5)

1. **Contract and conformance.** Document that `ValidateAccess` reads `scope`; add one issuer conformance test
   ("token minted for X is refused under Y; refused with no application when strict") run against **every** issuer and
   the remote verifier. An issuer that cannot pass is not usable in multi-pool, and `New` says so.
2. **`client_id` with the application id** (additive claim, as ADR 0007 decided), compared with `scope.ApplicationID(ctx)`.
   No compatibility window (decision 5): after deploy a token without `client_id` is refused, and users sign in once.
3. **Filter the active check in Go.** `IsAccessTokenActive(ctx, id)` adds `AND pool_id = $2` (and `app_id` with S1).
4. **Retire the code recycling (F5).** Option 1: `DeleteApplication` tombstones the code (`code || ':' || id`).
   Option 2: forbid reuse of a deleted code for N days. Option 1 is a data change in one function and needs no policy.
   With `client_id` the exposure is already closed; the tombstone is for log and audit clarity.

### S5. Repointing an application (F6)

| Option | What |
|---|---|
| **A. Forbid it in multi-pool** (recommended) | Moving an application to another pool is "create a new application, migrate users"; the operation stays only for the platform role and for an application with no live credentials |
| B. Allow it and revoke | Revoke every credential of the application (needs S1-A) and bump its `client_id` generation |

### S6. `auth` reads filtered in Go and RLS enforced (F7)

| Option | What | Cost |
|---|---|---|
| A. RLS only | Make it mandatory: `cmd/identity validate` fails when the instance has several pools and the policies are off, the tables are not `FORCE`d, or the role owns the tables or has `BYPASSRLS` | Low; protects against attackers 1 and 3; invisible in a code review |
| B. Go filters in the `auth` store | `AND pool_id = $n` on the by-id and by-hash queries; the memory adapter models pools; the isolation conformance suite covers `auth` | Medium and mechanical now that every row has `pool_id`; protects with RLS off |
| **C. Both** (recommended) | B first (testable without roles), A as the deploy gate | Together they are I5 |

### S7. WebAuthn per application (F8)

Ship a `webauthn.Router` that implements `ContextWebAuthnPort` and picks the relying party from the application on the
context, built from the same host map config (host → RP ID and origins). The ceremony records which relying party
began it and `Finish` uses the same one. The browser already scopes a credential to its RP ID; the router makes the
server refuse the rest.

### S8. The service-account lifecycle lives in the library (F10, I2) - decided

Decision 4: the library owns every step, so a second host (or the next consumer) adds an adapter, not a flow.
Today `serviceaccount.Service` does create, authenticate, rotate, revoke and list; what is missing is everything between
"a client id arrives" and "a scoped call runs".

| Piece | Where | What |
|---|---|---|
| Resolver | `serviceaccount.Resolver` port, Postgres adapter | `client id -> (account id, app id, pool id)` **without** a pool on the context; returns no secret and no hash |
| Exchange | `identity.Service.ServiceToken(ctx, clientID, secret)` | resolve, scope the context to the answer, `Authenticate` inside that pool, check the application is live, issue a short token (`sub = sa:<client id>`, `aud` = application code, `client_id` = application id), audit, observe, rate-limit by client id and IP |
| Caller verification | `identity.Service.AuthenticateCaller(ctx, raw)` | signature, expiry, `aud == client_id-resolved application code`, the account row is live and still points at the same application; returns the caller and a context scoped to its application and pool. A user token is refused |
| Management | existing `Create`, `RotateSecret`, `Revoke`, `List`, plus `RevokeAllForApplication` and `RotateSecret(id, keepPrevious time.Duration)`: the previous secret also authenticates until it expires; zero (the default and the answer to a leak) keeps today's immediate cut. Both hashes are always compared in constant time, and the audit says which one was used | the consumer decides who may call them |
| Transport | `identitygin` middleware (`RequireCaller`) and the token endpoint; **`identityconnect`** and **`identitygrpc`**, two modules, each with the caller interceptor (the current `callerauth`) | thin: they call `AuthenticateCaller` and nothing else |
| identity-service | deletes its `ServiceAccountRepository` wrapper, `Tokens` and `callerauth`; `/oauth/token` becomes a thin adapter over `ServiceToken` | the table is already the library's `service_accounts` |

The resolver is the delicate piece, because the lookup is by an identifier before any pool is known (the "secret
lookup" problem of the [earlier design](2026-10-29-secret-lookups-and-the-pool.md), here with no host to read).
**Decided: option D**, the most idiomatic one for the client-credentials grant, whose request carries only `client_id` and
the secret (RFC 6749 section 4.4, HTTP Basic or form). The library owns all of it, so the endpoint sends nothing else.

| Option | What | Cost |
|---|---|---|
| A. A narrow `SECURITY DEFINER` function | `client_app(client_id) -> (account_id, app_id, pool_id)` owned by a `BYPASSRLS` role (the owner is subject to `FORCE`d policies otherwise), a fixed `search_path`, `EXECUTE` only for the application role | One privileged object to audit and test with roles |
| B. The platform role does the lookup | A second connection pool with `BYPASSRLS` in every process that serves tokens | A privileged DSN in the service; wider blast radius |
| C. The client sends a routing hint (`audience`) and the secret is checked inside the hinted pool | No privileged object | A hint still has to map to a pool, which RLS hides; only fits a static set of applications |
| **D. The pool id is the prefix of the client id** (chosen) | The prefix is only a routing hint: `ServiceToken` puts that pool on the context and `Authenticate` checks the secret inside it, so a forged prefix finds nothing (`client_id` stays globally unique) | A format change, below |

How D works in the library:
- **Format:** `<pool id>.<random>`, the pool id in its canonical text form and the random part as today (hex). The separator
  is a dot because a colon is forbidden in a client id sent with HTTP Basic. Nothing in the id is secret.
- **Generation:** `serviceaccount.Service.Create` runs inside a pool and builds the id from it; an account cannot be given
  an id naming another pool, and a repoint of the application (forbidden in multi-pool by S5) never changes the pool of
  an account.
- **Parsing:** `serviceaccount.ParseClientID(id) -> (poolID, ok)`. A well-formed prefix selects the pool; an id with no
  dot is a **legacy** id and resolves to the default pool, so every account that works today keeps working; a malformed
  prefix is an authentication failure that still burns the constant-time comparison.
- **Exchange:** `ServiceToken` scopes the context to the parsed pool and then calls `Authenticate`. After it, the account's
  application, its pool and the token's `aud`/`client_id` come from the account row, never from the request.
- **Migration:** the accounts of pools other than the default one (which cannot authenticate today, F10) get prefixed ids
  by a data migration, and their owners read the new id from the console. Accounts of the default pool keep their
  ids; a later `identity` command can prefix them on request.
- **Enumeration:** an unknown pool, an unknown client id and a wrong secret cost the same and answer the same; the
  endpoint rate-limits by client id and by IP.
- **Test:** the matrix gains "a client id with another pool's prefix", "a prefix of a pool that does not exist" and "a
  legacy id while the instance is multi-pool".

**Legacy client ids** (decided: option C). Today's ids (hex, no dot) resolve to the default pool. That is a standing default inside a
design whose rule is that nothing defaults (I3).

| Option | What |
|---|---|
| A. Legacy ids forever | Simple; a hard-wired default pool in multi-pool mode |
| B. Refused unless `Config.AllowLegacyClientIDs` | Fail-closed in multi-pool; single-pool instances unchanged |
| **C. B plus a migration command** (chosen) | `identity service-accounts prefix --pool <pool> [--dry-run]` gives each account of the pool the prefixed `client_id` and keeps the old one as `legacy_client_id` valid until `legacy_until`; the audit says which id each token request used; when nobody uses the old one, it is dropped and `AllowLegacyClientIDs` goes off |

Apply in the same step to the identity-service check: a service token is valid only while its account row still names
the application in the token; moving or revoking the account cuts it at the next request.

### S9. Deploy-time gates (F11)

`cmd/identity validate` grows a `--multi-pool` check, which fails closed:
- every pool-scoped table has RLS enabled and forced; the connecting role does not own them and lacks `BYPASSRLS`;
- `--mapping`: each declared host's application exists, is live, has the declared id, code and pool (platform role);
- the issuer is strict (`RequireApplication`) and the `auth` store requires the pool;
- a single-pool instance is not flagged.
Correction (2026-10-29, L0-15): the stock `identity` command composes no service, so it cannot read whether the
issuer and the stores are strict. `identity.New` already refuses a non-strict graph when `Config.MultiPool` is on. The
`validate` checks go through a `WiringInspector` port that a deployment embedding the check implements; the stock
command reports `wiring: skipped`. The state of the catalog is read from Postgres (`pg_class`, `pg_policies`,
`has_table_privilege`), the table list comes from the installed schema areas, and `enable.sql` is repeatable. See the
[change note](../changes/2026-10-29-deploy-gates.md).
With a source that reads the row at boot (S2/S3), the start-up self-check belongs to the transport's host-map
builder, not to `identity.New` (which has no hosts and cannot import `identitygin`). With the S1 static source, the
check is the deploy-time `--mapping`.

### S10. Delegated administration: what a pool administrator may do (accepted 2026-10-29)

Security first, so the model is least privilege plus four rules:
1. **Ceilings only narrow downwards.** The platform decides whether a pool may ever share (`user_pools.allow_shared`, platform
   role only, behind `AllowSharedScopes`); the pool chooses within it (`session_scope`, `pat_scope_max`); an application can
   close further (`isolated`). No level can open what the level above closed.
2. **Narrowing is cheap, widening is costly.** Closing needs the permission only. Opening needs the permission **and** a
   fresh session (`RequireFresh`), is audited with the old and new value, and never goes above the ceiling. A deployment
   may also require **N approvers** for widening, configured at the platform level: `N = 1` is a single approver (the
   default), `N = 2` is two-person approval. The request snapshots `N` when it is created, so changing the setting does
   not move an in-flight approval. The switch is the platform's because it is a trust decision, not a pool's.
   **Where an approval lives:** the library owns it in the database, not behind a consumer port. Migration 040 adds
   `pool_setting_approvals` (one pending request: pool, operation, target application when the operation is
   `isolated`, old and new value, requester, `required_approvals` snapshot, status, expiry) and
   `pool_setting_approval_votes` (one row per approver, unique per request, carrying `pool_id` and pinned by a
   composite foreign key). A widening with `N > 1` creates a pending request and changes nothing; another
   administrator votes once, the requester cannot approve their own request, and when the votes reach `N` the change
   is applied once in the same transaction as the audit and the revokes. A rejection or an expiry applies nothing. The
   exported `tenancy.WithRequiredApprovals(n)` is the platform's switch; the service maps the operation to its
   permission and the consumer maps permissions to roles.
3. **Structural guardrails live in the library, authorization in the consumer.** The library cannot know your roles, so it
   exports the permission codes for each operation (every service names them the same) and the consumer maps them to roles.
   What no role can change is enforced by the library: the call acts in `scope.Pool(ctx)` (RLS), a `pool_id` in a request
   is ignored, the system application and the platform operators are untouchable, reserved codes are refused.
4. **Everything is audited and rate-limited**, and the last administrator of a pool cannot remove or suspend themself.

| Operation | Pool administrator |
|---|---|
| Read the pool, list applications and memberships | yes |
| Create or update an application of the pool | yes; the code is immutable, and a reserved or tombstoned code is refused |
| Delete a non-system application | yes; the code is tombstoned and its credentials revoked |
| Grant, suspend or revoke a membership | yes; revoking cuts the credentials of that application |
| `require_membership` | closing: yes; opening: widening (fresh session) |
| `applications.isolated` | setting it: an application administrator or the pool's; clearing it: the pool's, fresh session (and N approvers when required) |
| `session_scope`, `pat_scope_max` | narrowing: yes; widening: fresh session (and N approvers when required), only if the platform ceiling is on |
| Service accounts of the pool's applications | create (fresh session), rotate (the overlap is capped by `MaxRotationOverlap`), revoke |
| Read audit | the pool's events only; events with no pool (the platform's) never |
| Create, delete or rename a pool; move an application between pools | **platform only** |
| The system application, platform operators | **platform only** |
| `allow_shared`, `AllowSharedScopes`, the host-to-application map, signing keys, RLS roles, pruning, cross-pool reports, migrations | **platform only** |

Users, RBAC roles and impersonation inside the pool stay with the consumer's own authorization, as today; the structural rule
still applies (an administrator of pool P cannot name a user of pool Q: the stores answer "not found").

## Verification: the matrix that proves it

One harness, `identitytest.NewMultiPool`, with **two pools and two applications in the first** (P/X, P/Y, Q/Z) and
the same code string reused after deleting an application. Every row runs on the memory and Postgres adapters, with
RLS on and off:

| Attack | Expected |
|---|---|
| Access token of X used at Y (same pool) / at Z (other pool) | refused |
| Refresh token of X at Y / at Z | `ErrTokenInvalid`, nothing revoked |
| PAT, magic link, email code, OTT, trusted-device cookie of X at Y / Z | refused |
| Pre-auth, OAuth `state`, passkey ceremony begun at X completed at Y | refused |
| Non-member signs in to an invite-only application; member suspended then refreshes | refused |
| Application deleted, code reused in another pool, old token presented | refused (`client_id`) |
| `RepointApplication` with live sessions | refused, or all revoked |
| No pool / no application on the context, with the multi-pool mode on | `ErrNoPool` / `ErrNoApplication`, in every slice |
| C2 caller sends another `pool_id`, `app_id` or `user_id` | ignored or "not found", never served |
| `auth` store method called under pool B with a pool A id | not found, with RLS off |
| Pool with `session_scope = application`: session of X refreshed at Y | refused |
| Pool with `session_scope = pool`: session of X refreshed at Y / at an application of another pool | accepted, token minted for Y / refused |
| Pool switched from `pool` to `application`, then back | the shared sessions are revoked at the first switch and stay dead |
| Pool-wide PAT created where `pat_scope_max = application` | refused |
| Pool-wide PAT presented after the pool lowered `pat_scope_max` | refused |
| Service token of account S (application X) presented with another `aud`, or after S was revoked or repointed | refused |
| Service account of a non-default pool authenticates through the resolver | succeeds, scoped to its own pool |

## Sequencing

| Phase | Items | Schema | Compatibility |
|---|---|---|---|
| 0, no migration | S3-A (mode, strict `PoolSetting`, `RequireApplication`), S4-1/2/3 (conformance, `client_id`, Go filter on the active check), S2-A (membership at issue and refresh), S5-A, S7 (router), the matrix harness | none | additive; strict only with the mode on |
| 1, two migrations (040, 041) | S1-A (`app_id`, `shared`, the two policy columns on `applications`), S2-C (revoke on change), ceremonies bound, the backfill and the forced sign-in; 041 extends `ott_kind` for the email sign-in flows | forward-only | additive; legacy credentials revoked |
| 2 | S6-B (Go filters in `auth`), S6-A in `validate`, S9 | none | additive |
| 3 | S8 (the service-account lifecycle in the library, identity-service migrated onto it); v3: S3-C strict by default | a function or a client-id migration, per the resolver decision | additive in `identity`; identity-service drops its copies |

S8's bootstrap and caller verification do not depend on S1 and can run in parallel with Phase 1 if identity-service has
non-default pools today (F10 says it may not authenticate them).

Phase 0 closes the likeliest holes (F2, F3, F4, F5, F6) without touching the schema, and builds the matrix that Phase 1
turns green. S1 is the one change that cannot be skipped: without it, F1 stays open.

## What this does not give (state it in the product docs)

- Inside one instance the operator, the signing key and the database role are shared: the guarantee is **code + RLS
  against bugs**, not against the operator. Customers who do not trust each other need **separate instances**.
- Applications of one pool see the same users (and their passwords); `require_membership` and S1 limit what each
  application accepts, not who exists.
- A wrong `host → application` map is a wrong tenant *inside the pool it names*; S9 and the boot self-check reduce it,
  they do not remove it.

## Layers: what the library builds and what the service assembles

| Level | Rule | Who builds it |
|---|---|---|
| **0, enforcement** | Anything that puts the pool and the application on the context, binds a credential to them, or refuses what does not match. Mandatory: a service cannot opt out of it, and its tests ship with it | the library and its transport modules |
| **1, building blocks** | Reusable pieces with **no routes and no fixed API**: the service composes them | the library, opt-in, piece by piece |
| **2, the service** | Which flows to expose, at which paths, in which transport and shape, with which cookies, limits and console | each service |

### Level 0 inventory (everything to build)

"New" means it does not exist; "extends" means a piece exists and changes. Items marked **(added)** were not in the first
version of this document.

| # | Piece | Module | Closes | Phase | Status |
|---|---|---|---|---|---|
| L0-1 | **Multi-pool mode**: `WithMultiPool`, a strict `PoolSetting`, `WithRequiredPool` on the `auth` store, `scope.RequireApplication` and `ErrNoApplication`; `New` refuses a multi-pool config that leaves any off | `identity`, `scope` | F3, F11 | 0 | new |
| L0-2 | **Application-bound tokens**: the `client_id` claim and `Claims.AuthorizedParty`, `RequireApplication` on `KeyedIssuer`, the older `Issuer` made application-aware or refused in multi-pool, one issuer conformance test | `auth/jwt` | F4, F5 | 0 | extends |
| L0-3 | **Resource-server verification (added)**: `jwt.Verifier.ValidateAccessFor` bound to the application (`aud` and `client_id`) with a JWKS cache, for services that verify tokens without holding identity | `auth/jwt` | F4 | 0 | extends |
| L0-4 | **Membership gate**: a `Deps.Entry` port (`tenancy.CanEnter`) called by login, 2FA completion, OAuth, passkey, magic link, email code and refresh | `identity`, `auth` | F2 | 0 | new |
| L0-5 | **Application lifecycle safety**: repoint forbidden in multi-pool, the code tombstoned on delete | `tenancy` | F5, F6 | 0 | extends |
| L0-6 | **Credential binding**: `app_id` and `shared` on five tables, the stores, the backfill and the forced sign-in; pre-auth, OAuth, WebAuthn and one-time-token ceremonies carry `(pool, app)` | migration, `auth`, `pat` | F1, F9 | 1 | new |
| L0-7 | **Pool settings and the per-application flag**: `session_scope` and `pat_scope_max` on `user_pools`, `applications.isolated`, `tenancy.UpdatePoolSettings`, the approval flow for widening, audit, revoke on narrowing, `AllowSharedScopes` and the platform ceiling per pool (S10), the PAT scope at creation | migration, `tenancy`, `pat` | F1 | 1 | new |
| L0-8 | **Revoke on membership or scope change** (needs L0-6) | `auth`, `pat`, `tenancy` | F2 | 1 | done |
| L0-9 | **`auth` store filters in Go**, the memory adapter models pools, an isolation conformance case per store method | `auth/postgres`, `auth/memory`, `auth/storetest` | F7 | 2 | done |
| L0-10 | **Service-account lifecycle**: prefixed client ids (generate, `ParseClientID`, the migration), `ServiceToken`, `AuthenticateCaller` and `Caller`, `RevokeAllForApplication`, rotation overlap, rate limits, audit | `serviceaccount`, `identity` | F10 | 3 | new |
| L0-11 | **WebAuthn `Router`** implementing `ContextWebAuthnPort`, one relying party per application | `auth/webauthn` | F8 | 0 | new |
| L0-12 | **Error classification (added)**: the new sentinels (`ErrApplicationMismatch`, `ErrNotMember`, `ErrNoApplication`, `ErrSharedScopeDenied`) and a transport-neutral `Classify(err) Kind`, so each transport maps one table. Today `identitygin/errors.go` and identity-service's `rpc/errors.go` each carry their own | `auth`, `identity` | consistency of every refusal | 0 | new |
| L0-13 | **Observability and audit of the new decisions (added)**: audit events for cross-application refusal, membership refusal, service token issued or denied, pool setting changed, shared sessions revoked; `Observer` methods; a counter of pooled calls that start without a pool | `identity`, `identityotel` | detection | 0 to 3 | extends |
| L0-14 | **Host-map source (added)**: an `ApplicationSource` port, the S1 static source and a builder that produces the host → application map; no database read in `identitygin`; the deploy-time `--mapping` (L0-15) validates the application rows with the platform role | `identitygin` and each transport | F11 | 2 | done |
| L0-15 | **Deploy gates**: `identity validate --multi-pool` and `--mapping`; `migrations/rls/enable.sql` moves to `FORCE ROW LEVEL SECURITY` (today it only `ENABLE`s; `FORCE` is named in a comment) with role checks (not the owner, no `BYPASSRLS`). `enable.sql` also becomes repeatable (`DROP POLICY IF EXISTS` before each `CREATE POLICY`), so a deployment that applied the old script converges instead of failing; the policy and grant SQL stays unversioned (the catalog is the truth: `pg_class.relrowsecurity` and `relforcerowsecurity`, `pg_policies`, `has_table_privilege`), and `validate` checks the catalog. The table list is per installed slice (an opt-in slice such as `org/` ships its own `rls.sql`), not a fixed 18 | `cmd/identity`, `migrations/rls` | F7, F11 | 2 | done |
| L0-16 | **`identitygin` caller side and reference layout**: `RequireCaller`, the token endpoint as a pathless handler, a start-up assertion that the host-map middleware runs before `RequireAuth`; every route of the reference layout (`AccountRoutes`, `PasskeyRoutes`, `EmailSignInRoutes`...) prepends a `requireHostMap` check that, in multi-pool mode, refuses a request whose context has no pool and application; the layout runs the conformance suite through an HTTP `Driver` and is tested against `openapi/` | `identitygin` | F10, I2, I3 | 3 | new |
| L0-17 | **`identityconnect` and `identitygrpc` (new modules)**: caller interceptor, host-map interceptor (host or `:authority` through the host map), a permission interceptor driven by a procedure-to-permission map the service supplies, the error mapper (a `Kind` to a connect or gRPC code, over L0-12), and the metadata helpers (bearer token, client IP through trusted proxies, user agent). None depends on a message type | new modules | F10, I2 | 3 | new |
| L0-18 | **`identityclient` (added)**: the SDK of the identity service built on the library, not part of the library; check the service token client_id against the application the client expects and surface the new error reasons | `identityclient` | I2 | 3 | extends |
| L0-19 | **Conformance suite and harness**: `identitytest.NewMultiPool` and the attack matrix, written against a small `Driver` interface in neutral Go types (`Login`, `Refresh`, `CreatePAT`...). The library runs it over `*identity.Service` and over its own HTTP glue; a service that wants proof writes a thin `Driver` over **its own** transport and models and runs the same suite | `identitytest`, each service | all | harness in 0, grows each phase | new |
| L0-20 | **Contracts**: the additive `identity.v1` changes and `oauth.yaml`. They serve identity-service, `identityclient` and the frontends; the library does not import them | `contracts` | | 1 and 3 | extends |
| L0-21 | **Docs**: an ADR for application-bound credentials and pool settings (before the structural change), a multi-pool operation guide, the upgrade notes for the forced sign-in, the threat-model update, the TCB statement | `docs/` | | every phase | new |
| L0-22 | **Delegated administration guardrails (added)**: the pool-scoped operations of `tenancy` a pool administrator may call, with ceilings that only narrow downwards (platform, pool, application), a fresh session to widen, the library-owned approval tables and `WithRequiredApprovals(n)` for widening, the system application and reserved codes protected, rate limits and audit (S10) | `tenancy` | F6, I4 | 1 | new |

Seven pieces were missing from the first version (L0-3, L0-12, L0-13, L0-14, L0-18, L0-22, and `FORCE` inside L0-15). Of the
rest, L0-1, L0-2, L0-4, L0-5, L0-11, L0-12, L0-13 and the harness of L0-19 need no migration and are Phase 0.

### Level 1: building blocks, no routes and no models

The library never decides a path, a service list, an API shape or a request model.

- **The use cases are the reusable layer.** `identity.Service` already takes and returns plain Go types. A handler of any
  transport is: decode the service's own message, call the use case, encode the result. That part is the service's, because
  the message is the service's contract.
- **REST (`identitygin`).** The cross-cutting glue stays in the library: `RequireAuth`, `RequirePermission`, `HostMap`,
  `RequireCaller`, `Cookies`, `RequireSameOrigin`, `DeviceInfo`, the error-to-problem mapper. A **handler** ships only where a
  standard fixes the shape: the token endpoint (RFC 6749), the JWKS document (RFC 7517) and the OAuth callbacks. Each is a
  pathless `gin.HandlerFunc` the service mounts where it wants. The route sets that exist today (`AccountRoutes`,
  `PasskeyRoutes`, `EmailSignInRoutes`...) stay as an explicit **reference layout** with its default JSON. It is part of level 0
  (L0-16): same guarantees, same suite, fail-closed in multi-pool. Mounting it is optional; nothing else depends on it.
- **RPC (`identityconnect`, `identitygrpc`).** The library holds what does not depend on a message type: the interceptors of
  level 0, the permission interceptor, the error mapper and the metadata helpers (L0-17), and accessors for the caller and the
  claims on the context. It ships **no** request-to-input or result-to-response mapping, because those would fix the
  contract. The service writes its handlers against its own generated interface, and registers them itself.
- **`identity.v1` is the contract of the platform's identity service** (identity-service, `identityclient`, the frontends). It
  is not the library's, and the library does not import it. A service may use it, extend it or define another.
- What a service cannot do is skip level 0, and it can prove it did not with the conformance suite (L0-19).

### Level 2: left to the service

Which flows exist and at which paths; the transport (REST, gRPC, connect or several); cookies, CORS, CSRF and the
password length at the boundary; the console and the admin API (`identity.admin.v1`); rate-limit settings; endpoints of
its own; deployment topology.

## What moves out of identity-service

Classified from package names, sizes and imports (not every file was read):

| Goes to the library or a transport module | Stays in identity-service |
|---|---|
| The service-account flow: the library's `ServiceToken`, `AuthenticateCaller`, the resolver; `library/serviceaccounts.go` and `library/tokens.go` shrink to nothing | The console and its use cases (`console*.go`, `consoleoperators.go`, `consoleapps.go`), `adminapi`, `adminconnect`, `adminauth` (the admin token), `internal/adminui` |
| `transport/callerauth` -> `identityconnect` and `identitygrpc` (interceptors) | The platform's audit and its event bus (`audit`, `appaudit`, `bus`), `appsettings` (delivery settings), `keyregistry`, the `importer`, `bootstrap`, `config`, `cmd/identity-server` |
| `transport/rest/oauth.go` (`/oauth/token`) -> a handler in `identitygin` over `ServiceToken` | The system application and operator logic (`library/system.go`) |
| Only what is independent of a message type inside `transport/rpc` and `callerauth`: the error-to-code mapping, the device and bearer helpers | The `identity.v1` servers themselves (`transport/rpc`, `connect`, `grpc`, about 1,500 lines of message mapping), `transport/problem`, `transport/wire` |

The `identity.v1` servers stay in identity-service: they translate identity-service's own contract, and a contract is not the
library's to fix. If a second host ever wants to serve `identity.v1`, the mapping is extracted then, as an optional module
that depends on `contracts` (the house rule: extend when a second consumer imports it), not as part of `identity`.

## Contracts

`identity.v1` lives in the shared `contracts` module (`proto/ralvarezdev/identity/v1`: Auth, Account, PAT, Access, Pool, Application,
ServiceAccount, User) so that clients import the stubs without a service module, and the TypeScript package comes from the
same source. It is the contract of the **platform's identity service** and of its client, `identityclient`. The library
does not depend on it: a service that embeds `identity` defines the contract it wants, and this work only decides who owns
what.

| Layer | Policy |
|---|---|
| `identity` and the transport modules | Import no generated contract. They offer use cases, middleware, interceptors and helpers (level 0 and 1) |
| `identity.v1` | Owned with identity-service and `identityclient`. Changes are **additive only** (`buf breaking` with `FILE` stays green); behavior a schema cannot say (a token without `client_id` is refused, a PAT's scope) goes in the field comments and the guide |
| `identity.admin.v1`, `identity.audit.v1`, `app.audit.v1` | In `contracts` only so frontends and clients can import them; they describe identity-service's console, and **their implementation is the product's** |
| A consumer's own API (finance's gRPC API, for instance) | Stays in the consumer, as the module's guide says |
| A service that serves `identity.v1`, or its own contract | Maps messages to the use cases itself and owns that mapping. The guarantees are the library's as long as it goes through level 0; it proves it with the conformance suite through its own `Driver` |

Additive changes identity-service and `identityclient` need (to confirm against each message when writing them):
- `PoolService`: the `session_scope` and `pat_scope_max` fields on `Pool` and an `UpdatePoolSettings` call.
- `AuthService`: the session message gains `application_id` and `shared`; `ValidateAccessTokenResponse` gains the token's `client_id`.
- `PATService.CreatePAT`: a `scope` enum (application or pool).
- `ServiceAccountService.RotateServiceAccountSecret`: a `keep_previous` duration; the documentation of `client_id` describes the prefix.
- `common.v1` errors: reasons for "application mismatch" and "not a member".
- The token endpoint is **not in the contract today** (no `/oauth/token` or `client_credentials` in `openapi/contexts`). Add an
  `oauth.yaml` context describing it as the RFC 6749 client-credentials grant, so `connectrpckit.ClientCredentialsSource`,
  `identitygin` and the docs agree on one description.

Release order: `identity`, then `identitygin`, `identityconnect` and `identitygrpc`, in parallel with the additive
`contracts` change; then `identity-service` and `identityclient`, which need both. The library no longer waits for `contracts`.

## Open questions

Resolved on 2026-10-29, before phase 1:

1. **The S10 model: approved with a configurable number of approvers.** Ceilings narrow downwards, narrowing needs the
   permission only, and widening needs a fresh session and the platform ceiling. The deployment may additionally
   require **N approvers for widening** (`N = 1` by default, `N = 2` for two-person), configured at the platform level
   and snapshotted into each request. The approvals live in the library's tables (`pool_setting_approvals` and its
   votes), so every host enforces the same flow. Do not make it a per-pool switch: a pool cannot choose its own trust
   bar.
2. **The reference layout of `identitygin` is level 0, verified and fail-closed, but optional to mount.** A service
   may mount its own routes; the same suite proves the layout and nothing depends on it being mounted. This keeps
   decision 12 (level 1 imposes no routes).
