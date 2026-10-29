---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, plans/2026-10-29-multi-pool-hardening.md, adr/0007-resolve-the-tenant-at-the-edge.md, changes/2026-10-29-every-tenant-row-carries-its-pool.md]
---

# Multi-pool hardening, phase 0: no application acts as another

## Why

The pool became a database-enforced boundary in the tenant-isolation work, but the **application**
did not: a token minted while serving application X was accepted at Y (the audience followed the
context, the older issuer ignored it), a refresh token had no application at all, `is_membership`
was never asked outside `tenancy`, a forgotten `scope.WithPool` fell back to the default pool, and a
repoint or a recycled application code could silently move credentials. The design records the
findings (F1-F11) and the decisions; [phase 0](../plans/2026-10-29-multi-pool-hardening.md) closes
the ones that need no migration and builds the matrix that phase 1 turns green.

## What changed

- **Multi-pool mode (L0-1).** `identity.WithMultiPool()` sets `Config.MultiPool`. `New` refuses to
  start unless the auth store and the user store report `RequiresPool()` and the issuer reports
  `RequiresApplication()`, with `ErrMultiPoolConfig` naming the missing piece. `scope` gains
  `HasApplication`, `RequireApplication`, `ErrNoApplication` and `PoolSettingStrict`.
  `auth/postgres.NewStore` and `auth/memory.NewStore` gain `WithRequiredPool()`; the Postgres one
  wraps the sqlc DB in a guard so every method refuses a call without a pool, including the
  row-level-security setting path (`SendBatch`). `user/*` exposes `RequiresPool()` (the store) and
  `user.Service` forwards it.
- **Application-bound access tokens (L0-2).** Every access token minted while the context carries an
  application now has `client_id = scope.ApplicationID`, and `aud` is that application's code; both
  issuers (`jwt.Issuer` and `jwt.KeyedIssuer`) and both modes are covered by one conformance test.
  `RequireApplication()` on either issuer makes a missing application `scope.ErrNoApplication`, and
  a token minted for another application is `auth.ErrApplicationMismatch` joined with
  `auth.ErrTokenInvalid` (so a caller that already maps the old sentinel keeps answering 401). No
  compatibility window: in strict mode a token without `client_id` is refused.
- **Resource-server verification (L0-3).** `jwt.Verifier.RequireApplication()` and
  `ValidateAccessForApplication(ctx, raw, code, appID)` check both halves. `ValidateAccessFor`
  keeps its audience-only contract when the context carries no application, and now also checks client_id
  when it does. The JWKS cache (`JWKSClient`) is unchanged.
- **The active-token check names the pool (L0-2/L0-4 step).** `IsAccessTokenActive` filters
  `pool_id` in SQL and in the memory adapter, so a token of another pool is not active even with
  the policies off.
- **Membership gate (L0-4).** `auth.EntryChecker` (`tenancy.Service.CanEnter` satisfies it) is
  wired through `identity.Deps.Entry` and `identitytest.WithEntry`. `auth.Service.IssueTokenPair`
  and `Refresh` call it before issuing anything; a denied user gets `auth.ErrNotMember` and nothing
  is minted or revoked. Every sign-in flow ends in `IssueTokenPair` (password, 2FA completion,
  OAuth, passkey, magic link, email code), so the gate covers them without a per-flow copy.
- **Application lifecycle (L0-5).** `tenancy.WithMultiPool()` makes `RepointApplication` return
  `ErrRepointNotAllowed` before touching the store. `DeleteApplication` tombstones the code
  (`code || ':' || id`) in Postgres and memory, so a deleted code can be reused by a new
  application without reviving the old one's tokens; the `client_id` check refuses them.
- **WebAuthn per application (L0-11).** `webauthn.Router` implements `auth.ContextWebAuthnPort`
  (and the plain port and `DiscoverableLoginPort` over its default) and picks the relying party by
  application id, then code, then default. An application with no relying party is
  `ErrRelyingPartyUnknown`.
- **Error classification (L0-12).** `auth.ErrApplicationMismatch`, `auth.ErrNotMember` and
  `auth.ErrSharedScopeDenied` (`pat`/session scope, used in phase 1). `identity.Classify(err) Kind`
  is the one transport-neutral table; `identitygin.ErrorProblem` maps `Kind` to HTTP and keeps a
  small message-override list for the cases where the generic message loses meaning.
- **Observability (L0-13).** `identity.ScopeRefusalObservation`, the optional
  `identity.ScopeObserver` (`ScopeRefused`) and `Service.ScopeRefusals()` count and report a refused
  call: `no_pool`, `no_application`, `application_mismatch` and `not_member`. It is a second-half
  interface like `PasswordHashObserver`, so the three-method `Observer` stays stable. Audit
  recording is not wired in phase 0: the library has no audit port on the use cases yet, and a
  no-pool event has no pool to be written under.
- **The matrix (L0-19 harness).** `identitytest.NewMultiPool` (memory) and
  `identitytest.NewMultiPoolPostgres` (Postgres, RLS setting on or off) build two pools (P, Q) and
  three applications (X invite-only and Y in P, Z in Q) with Alice, Carol and Bob.
  `identitytest.RunAttackMatrix` runs the phase-0 rows over a neutral `Driver`; a service proves its
  own transport by implementing the `Driver` and running the same function. `MatrixPhaseOne()` lists
  the rows that need the phase-1 migration.

## Compatibility

- Single-pool deployments change only where they already scoped an application: a token minted with
  `scope.WithApplication` now carries `client_id`, and validating it without the application is refused.
  A deployment that never sets an application is unchanged.
- `identity.WithMultiPool()` is opt-in and is the only way to get the strict refusals; turning it on
  is the deploy-time decision with the forced sign-in of decision 5.
- `tenancy.WithMultiPool()` is opt-in; without it `RepointApplication` behaves as before.
- `auth.NewService`/`identity.New` signatures are unchanged; the new ports (`Deps.Entry`,
  `Extensions.Entry`) are optional fields.
- No migration: phase 0 touches no schema. The `IsAccessTokenActive` query gained a parameter, and
  `DeleteApplication`'s query gained a tombstone, both within the existing columns.

## Verification

- `go test ./...` (the root, `auth/*`, `user/*`, `pat/*`, `tenancy/*`, `identitytest`,
  `identitytest/postgres` and the archtest gate).
- `identitytest/postgres`: `TestIntegrationAttackMatrixPostgres` and `TestIntegrationAttackMatrixPostgresRLS` (the test
  database does not enable the policies; the rows prove the Go filters, not the database half).
- `task check` up to `scan`; `govulncheck` reports the standard-library advisories fixed in Go
  1.27.2, which is an environment upgrade and not a code change.
- `python3 -I .claude/skills/docs-architect/scripts/docs_lint.py docs`.

## Not in phase 0

Refresh tokens, PATs, one-time tokens, trusted devices and ceremonies bound to `(pool, app)`; the
pool session scope and `pat_scope_max`; the `auth` store's Go filters for every read; the deploy
gates and `FORCE` row-level security; the service-account lifecycle. Those are phases 1 to 3, and
`MatrixPhaseOne` names the rows they own.
