---
status: active
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, adr/0008-bind-credentials-to-the-application.md, changes/2026-10-29-multi-pool-phase-0.md, changes/2026-10-29-multi-pool-phase-1.md, guides/row-level-security.md]
---

# Operating identity with more than one pool

An instance serves one pool by default: a call with no scope acts in the default pool and the
deployment-wide audience applies. Serving several pools is a mode you turn on, and in that mode a
call that forgot its pool or its application is refused instead of answered with a default. Phase 0
built the mode, the access token and the membership gate; phase 1 bound every credential row
(refresh tokens, PATs, one-time tokens, trusted devices, ceremonies) and added the pool settings and
their approval flow.

## 1. Resolve the tenant at the edge

The deployment declares `host → application`; the application row is the source for the pool and
the code. Before any identity call, set both on the context:

```go
ctx = scope.WithPool(ctx, app.PoolID)
ctx = scope.WithApplicationNamed(ctx, app.ID, app.Code, app.Name)
```

`identitygin.HostMap`/`Middleware` does it from a static map (ADR 0007). A host the map does not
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
    Entry: tenancyService, // org.Service.CanEnter; omit if every application is open
}, identity.WithMultiPool())
```

`identity.New` refuses to start with `ErrMultiPoolConfig` when `WithMultiPool` is on and the auth
store or the user store does not require a pool, or the issuer does not require an application.
`scope.PoolSettingStrict` is the setting a store hands to `pgkit.NewContextDB` when it must not set
the default pool.

The mode is a deploy-time decision: from the first request, a token without `client_id` is refused and
users sign in once. There is no compatibility window.

## 3. What a token is bound to (phase 0)

<!-- diagram: docs/diagrams/service-account.mmd -->
```mermaid
flowchart LR
    create["serviceaccount.Create(ctx)<br/>client id = &lt;pool id&gt;.&lt;random&gt;"] --> secret["secret shown once,<br/>stored as a hash"]
    secret --> auth["Authenticate(client id, secret)<br/>the pool comes from the prefix"]
    auth --> tokens["identity.ServiceTokens<br/>access token for the application"]
    secret --> rotate["RotateSecretKeepPrevious<br/>overlap window"]
    rotate --> auth
```
<!-- /diagram -->

<!-- diagram: docs/diagrams/pat.mmd -->
```mermaid
flowchart LR
    user["Signed-in user"] --> create["CreatePAT / CreatePATWithScope<br/>raw token shown once"]
    create --> store["hash stored;<br/>scope application or pool"]
    store --> auth["AuthenticatePAT(raw)<br/>same claims as a session"]
    auth --> policy["a pool scope needs the pool's PATScopeMax"]
```
<!-- /diagram -->

- An access token minted while serving application X has `aud = X.code` and `client_id = X.id` (the
  JWT access-token profile, RFC 9068; the application id is the client id in this deployment). It is
  accepted only while the call acts for X: `ValidateAccess` reads the scope, and
  `jwt.Verifier.ValidateAccessForApplication(ctx, raw, code, id)` is the resource-server form for a
  service that knows which application it serves. Another application is `ErrApplicationMismatch`
  (joined with `ErrTokenInvalid` for callers that already mapped it). `azp` is reserved for an
  OpenID Connect ID Token, if the platform ever issues one; no access token carries it.
- `IsAccessTokenActive` filters the pool in SQL and in the memory adapter, so with the policies off
  a token of another pool is still not active.
- Every credential row (refresh token, access token, one-time token, trusted device, PAT) carries
  `app_id` and `shared`. A credential of X is accepted at Y only when it is shared, the pool's
  `session_scope` is still `pool`, Y is not isolated and the pool is the same. `Refresh` re-checks
  the policy and mints the new access token for Y, never for X.
- A one-time token, a trusted device, an OAuth `state` or a WebAuthn ceremony begun at X is refused
  at Y. The pending second factor is scoped the same way.

## 4. Pool settings and widening

<!-- diagram: docs/diagrams/approvals.mmd -->
```mermaid
sequenceDiagram
    autonumber
    participant A as Tenant administrator
    participant S as org.Service
    participant DB as pool_setting_approvals

    A->>S: UpdatePoolSettings(ctx, pool, settings)
    S->>S: narrowing is direct, widening needs votes when required
    S->>DB: INSERT approval (operation, from, to, required votes)
    Note over DB: pending
    A->>S: ApproveSetting(approvalID)
    S->>DB: INSERT the vote, count the votes
    alt fewer votes than required
        DB-->>S: still pending
    else enough votes
        S->>DB: apply the setting and the decision in one transaction
        S->>S: revoke the credentials the change invalidates
    end
```
<!-- /diagram -->

`user_pools.session_scope` (application default / pool) decides whether a session is shared;
`user_pools.pat_scope_max` does the same for PATs; `user_pools.allow_shared` is the platform ceiling;
`applications.isolated` closes sharing for one application and never opens it.
`identity.CreatePATWithScope(..., pat.ScopePool)` is refused with `pat.ErrScopeDenied` when the pool
does not allow it.

`org.UpdatePoolSettings(ctx, poolID, actorID, settings)` narrows immediately. Widening is a
pending approval when the platform sets `org.WithRequiredApprovals(n)` above one: the request
carries a `required_approvals` snapshot, the requester cannot approve their own request, one rejection
or an expiry applies nothing, and the change applies once when the votes reach the snapshot.
`SetApplicationIsolated` follows the same rule when clearing the flag; `SetPoolAllowShared` is
platform work. `ApproveSetting`, `RejectSetting` and `ListPendingApprovals` run the flow.

`org.WithCredentialRevoker` is the port the library calls when a policy narrows
(`RevokeShared`) or a membership is suspended or removed (`RevokeUserApplication`). Wire it over your
auth and PAT stores; without it the policy is enforced for new credentials, but the old ones wait for
their TTL.

## 5. Membership

`Deps.Entry` is an `auth.EntryChecker`; `org.Service.CanEnter` satisfies it. When it is wired,
every sign-in and every refresh asks it before issuing anything: an invite-only application refuses
a non-member with `auth.ErrNotMember`, and a membership suspended after a session started cuts the
session at its next refresh without revoking it. `require_membership = false` means every user of
the pool enters.

The gate is optional so a deployment of open applications changes nothing; wire it in a multi-pool
instance.

## 6. Application lifecycle

- `org.WithMultiPool()` refuses `RepointApplication` with `ErrRepointNotAllowed`: moving an
  application would carry its audience and its credentials to another pool's users. Create a new
  application and migrate the users.
- `DeleteApplication` tombstones the code (`code:id`), so a code can be reused by a new application.
  A token of the deleted application still names the old `client_id` and is refused at the new one.

## 7. Prove it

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

## 8. Refusals and telemetry

`identity.Classify(err)` returns the transport-neutral `Kind`; `identitygin.ErrorProblem` maps it to
HTTP. A missing pool or application is a server-side wiring error (500), an application mismatch is
401, a non-member is 403. `identity.ScopeObserver` (`ScopeRefused`) and `Service.ScopeRefusals()`
count them: a busy `no_pool` or `no_application` count means a serving path forgot its tenant.

## What this does not cover

The operator, the signing key and the database role are shared inside one instance: the guarantee is
code plus row-level security against bugs, not against the operator. Applications of one pool see
the same users; membership and the phase-1 bindings limit what each accepts, not who exists.
Customers that must not trust each other need separate instances.
