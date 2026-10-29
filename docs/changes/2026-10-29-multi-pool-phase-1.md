---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, plans/2026-10-29-multi-pool-hardening.md, adr/0008-bind-credentials-to-the-application.md, changes/2026-10-29-multi-pool-phase-0.md]
---

# Multi-pool hardening, phase 1: the credential knows its application

## Why

Phase 0 bound the access token and made the pool and the application strict, but the **session, the PAT,
the one-time token and the remembered device** still belonged to a pool, not to an application. A refresh
token from X could be presented at Y and mint a token for Y. This phase adds the missing column, the pool
policy and the approval flow of ADR 0008.

## What changed

- **Migration 040** adds `app_id` and `shared` to `refresh_tokens`, `access_tokens`, `one_time_tokens`,
  `trusted_devices` and `personal_access_tokens`, with a composite `(app_id, pool_id)` foreign key to
  `applications`. `user_pools` gains `session_scope`, `pat_scope_max` and `allow_shared`;
  `applications` gains `isolated`. Two tenant tables hold the widening approvals:
  `pool_setting_approvals` (with the `required_approvals` snapshot) and
  `pool_setting_approval_votes` (one vote per administrator, unique per request). The backfill gives a
  pool with one live application to its credentials, revokes the live credentials of any other pool and
  binds the rest to the oldest application to satisfy `NOT NULL`; a pool with live credentials and no
  live application makes the migration fail with an actionable message.
- **The stores apply the acceptance rule in SQL and in memory.** A credential is accepted at application
  Y when it belongs to Y, or when it is `shared`, the pool's `session_scope` is still `pool`, Y is not
  isolated, and the token belongs to the same pool. `IsAccessTokenActive`, `FindRefreshTokenByHash`,
  `ListSessionsByUser`, `FindOTTByHash`, the trusted-device lookups and the PAT lookups all filter by
  `(pool, application)`. Writes stamp `app_id` and `shared` from the context and the pool policy. A call
  with no application keeps the single-pool behavior (any application of the pool); a named application
  is enforced.
- **Issuance.** `auth.Service` sets `AppID`, `PoolID` and `Shared` on the access and refresh tokens from
  `tenancy.Service.Shared` (`session_scope = pool`, `allow_shared`, and not `isolated`); OTTs and
  remembered devices get the same bit. `Refresh` re-checks the policy for a shared session and for an
  isolated application, so narrowing cuts it at the next rotation.
- **PAT scope.** `identity.CreatePATWithScope` takes `application` (the default) or `pool`; a pool-scoped
  PAT is refused with `pat.ErrScopeDenied` unless `pat_scope_max = pool`, `allow_shared` is on and the
  application is not isolated. The PAT row records the scope as `shared`, and `AuthenticatePAT` applies
  the same acceptance rule.
- **Pool settings and approvals.** `tenancy.UpdatePoolSettings(ctx, poolID, actorID, settings)` narrows
  immediately and, when the platform requires more than one approver, turns a widening
  (`application → pool`) into a pending request. `tenancy.WithRequiredApprovals(n)` is the platform's
  switch (1 by default, 2 is two-person); `SetPoolAllowShared` is the platform ceiling;
  `SetApplicationIsolated` applies closing immediately and clearing through the approval flow.
  `ApproveSetting`, `RejectSetting` and `ListPendingApprovals` complete it. The requester cannot approve
  their own request, one rejection or an expiry applies nothing, and the change is applied once when the
  votes reach the snapshot.
- **Revoking on the way down (L0-8).** `tenancy.WithCredentialRevoker` receives `RevokeShared` when a
  policy narrows or an application becomes isolated, and `RevokeUserApplication` when a membership is
  suspended or removed. The port is called; wiring it over the auth and PAT stores is the consumer's.
- **Ceremonies.** OAuth ceremonies carry `(pool, app)` and refuse a callback from another one; WebAuthn
  ceremonies carry them in the struct and in the scoped `CeremonyStore` (memory and Valkey), so a
  ceremony begun at X cannot finish at Y; the pending second factor uses a scoped `PreAuthStore`, and a
  legacy user-only value still resolves.
- **Docs and contracts.** `identity.v1` changes are additive and for identity-service/identityclient:
  `Pool.session_scope`, `pat_scope_max`, `UpdatePoolSettings`, `PAT.scope`, the session's
  `application_id`/`shared`, the validation response's `client_id`, and the new error reasons. The
  library does not import `contracts`.

## Compatibility

- **Forced sign-in.** A token without `client_id`/`azp` is refused from the first request; a credential
  of a pool with several applications is revoked by the backfill. This is accepted in ADR 0008.
- Migration 040 is forward-only. Run it with a role that can read every pool; a pool with live
  credentials and no live application stops it and names the problem.
- Single-pool deployments that never scope an application keep working: an empty application in the
  store queries means "any application of the pool".
- `session_scope`, `pat_scope_max` and `allow_shared` default to `application`/`application`/false.

## Verification

- `go test ./...` (memory and Postgres; the Postgres matrix runs with the RLS setting on and off).
- `task test:integration` runs `TestIntegrationAttackMatrixPostgres` and its RLS variant.
- `task lint`, `task align:check`, `task sqlc:check`, the docs linter.
- `task check` still stops at `govulncheck` for the Go 1.27.1 standard-library advisories fixed in
  1.27.2; everything before it passes.

## Still open after this phase

- The concrete `CredentialRevoker` over the auth and PAT stores (the port and its calls are in place).
- End-to-end matrix rows for a one-time token, a trusted device and a 2FA/WebAuthn ceremony moved
  between applications (the store rules and the scoped ceremony/pre-auth stores are in place; the
  driver rows are not).
- The single-use approval apply is sequential, not one database transaction; a failure between the
  vote and the apply reports the error and can be retried.

## Follow-up (2026-10-29)

The three items above are closed in
[the phase-1 residuals note](2026-10-29-multi-pool-phase-1-residuals.md): the revoker is
`identity.NewCredentialRevoker` over the auth/PAT stores, the matrix rows run, and
`ApprovalApplier` applies a vote and its change in one transaction. That note also records
the one gap this phase left: the Postgres `ott_kind` enum does not include `magic_link` or
`email_code`, so those two flows need a forward-only migration before phase 2.
