---
status: active
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, adr/0007-resolve-the-tenant-at-the-edge.md, changes/2026-10-29-multi-pool-phase-0.md, guides/row-level-security.md]
---

# Operating identity with more than one pool

An instance serves one pool by default: a call with no scope acts in the default pool and the
deployment-wide audience applies. Serving several pools is a mode you turn on, and in that mode a
call that forgot its pool or its application is refused instead of answered with a default. This
guide is the first version (phase 0): the mode, the tokens, the membership gate and the attack
matrix. Phase 1 adds the credential rows (refresh tokens, PATs, one-time tokens, trusted devices,
ceremonies) and the pool settings.

## 1. Resolve the tenant at the edge

The deployment declares `host → application`; the application row is the source for the pool and
the code. Before any identity call, set both on the context:

```go
ctx = scope.WithPool(ctx, app.PoolID)
ctx = scope.WithApplicationNamed(ctx, app.ID, app.Code, app.Name)
```

`identitygin.Tenants`/`Middleware` does it from a static map (ADR 0007). A host the map does not
declare is refused; a consumer that already resolves its tenant keeps its middleware and sets the
same scope. The pool and the application are never read from the token.

## 2. Turn the mode on and make the pieces strict

```go
users := userpostgres.NewStore(pool, userpostgres.WithRequiredPool(), userpostgres.WithRowLevelSecurity())
authStore := authpostgres.NewStore(pool, authpostgres.WithRequiredPool(), authpostgres.WithRowLevelSecurity())
issuer, _ := jwt.NewKeyedIssuer(cfg)
issuer.RequireApplication()

svc, err := identity.New(identity.Deps{
    Users: users, Store: authStore, Issuer: issuer, /* ... */
    Entry: tenancyService, // tenancy.Service.CanEnter; omit if every application is open
}, identity.WithMultiPool())
```

`identity.New` refuses to start with `ErrMultiPoolConfig` when `WithMultiPool` is on and the auth
store or the user store does not require a pool, or the issuer does not require an application.
`scope.PoolSettingStrict` is the setting a store hands to `pgkit.NewContextDB` when it must not set
the default pool.

The mode is a deploy-time decision: from the first request, a token without `client_id` is refused and
users sign in once. There is no compatibility window.

## 3. What a token is bound to (phase 0)

- An access token minted while serving application X has `aud = X.code` and `client_id = X.id` (the
  JWT access-token profile, RFC 9068; the application id is the client id in this deployment). It is
  accepted only while the call acts for X: `ValidateAccess` reads the scope, and
  `jwt.Verifier.ValidateAccessForApplication(ctx, raw, code, id)` is the resource-server form for a
  service that knows which application it serves. Another application is `ErrApplicationMismatch`
  (joined with `ErrTokenInvalid` for callers that already mapped it). `azp` is reserved for an
  OpenID Connect ID Token, if the platform ever issues one; no access token carries it.
- `IsAccessTokenActive` filters the pool in SQL and in the memory adapter, so with the policies off
  a token of another pool is still not active.
- Refresh tokens, PATs, one-time tokens, trusted devices and ceremonies are **not yet** bound to an
  application: phase 1 adds `app_id` and `shared` to those tables and the forced sign-in covers
  them. Do not treat a refresh token as application-bound before that migration.

## 4. Membership

`Deps.Entry` is an `auth.EntryChecker`; `tenancy.Service.CanEnter` satisfies it. When it is wired,
every sign-in and every refresh asks it before issuing anything: an invite-only application refuses
a non-member with `auth.ErrNotMember`, and a membership suspended after a session started cuts the
session at its next refresh without revoking it. `require_membership = false` means every user of
the pool enters.

The gate is optional so a deployment of open applications changes nothing; wire it in a multi-pool
instance.

## 5. Application lifecycle

- `tenancy.WithMultiPool()` refuses `RepointApplication` with `ErrRepointNotAllowed`: moving an
  application would carry its audience and its credentials to another pool's users. Create a new
  application and migrate the users.
- `DeleteApplication` tombstones the code (`code:id`), so a code can be reused by a new application.
  A token of the deleted application still names the old `client_id` and is refused at the new one.

## 6. Prove it

`identitytest.RunAttackMatrix(t, mp)` runs the phase-0 rows over a `Driver`. The library runs it over
the memory and Postgres adapters (`identitytest` and `identitytest/postgres`, the latter with the
RLS setting on and off); a service implements the driver over its own transport and runs the same
function:

```go
type myDriver struct{ /* the service's own client or handlers */ }
func (d myDriver) Login(ctx context.Context, email, password string) (auth.TokenPair, error) { /* ... */ }
// Refresh and ValidateAccess likewise

func TestMyServiceMatrix(t *testing.T) {
    t.Parallel()
    identitytest.RunAttackMatrix(t, identitytest.NewMultiPool(t)) // replace with your driver
}
```

`identitytest.MatrixPhaseOne()` lists the rows phase 0 cannot pass; they are the phase-1 work.

## 7. Refusals and telemetry

`identity.Classify(err)` returns the transport-neutral `Kind`; `identitygin.ErrorProblem` maps it to
HTTP. A missing pool or application is a server-side wiring error (500), an application mismatch is
401, a non-member is 403. `identity.ScopeObserver` (`ScopeRefused`) and `Service.ScopeRefusals()`
count them: a busy `no_pool` or `no_application` count means a serving path forgot its tenant.

## What this does not cover

The operator, the signing key and the database role are shared inside one instance: the guarantee is
code plus row-level security against bugs, not against the operator. Applications of one pool see
the same users; membership and the phase-1 bindings limit what each accepts, not who exists.
Customers that must not trust each other need separate instances.
