---
status: draft
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, adr/0007-resolve-the-tenant-at-the-edge.md, adr/0008-bind-credentials-to-the-application.md, designs/2026-10-29-deployment-and-consumption-models.md, backlog/identity.md]
---

# Multi-pool hardening: execution plan

## Scope

In: building the 22 level-0 pieces (L0-1 to L0-22) of the [multi-pool hardening design](../designs/2026-10-29-multi-pool-hardening.md)
so that, in an instance serving several pools, no application can pass as another, issue a credential for another pool or
application, or use one issued for another. The design holds the findings (F1-F11), the decisions (1-19) and the reasoning; this plan
only orders the work. Out: the `identity.v1` servers (they stay in the owner's identity service), a database per pool, the
`org/` slice.

The design was written by reading the code, **without running it**. Every claim a task relies on is re-checked in code first; a
claim that turns out wrong is fixed in the design in the same commit.

## Ground rules

- Additive changes; a behavior change that cannot be additive (credentials bound to the application, `client_id` required) is behind
  the multi-pool mode and recorded for v3. No tag, no push.
- Test first: the attack matrix of the design (`identitytest.NewMultiPool`) goes red before each piece and green after, on the
  memory and the Postgres adapters, with RLS on and off.
- The library imports no generated contract (`contracts`) and none of the owner's service. Level 0 refuses; level 1 composes;
  level 2 is the service's.
- Schema changes are forward-only goose migrations regenerated through sqlc; every new column is covered by the RLS policies and
  the composite foreign keys.
- A structural change starts with its ADR: [ADR 0008](../adr/0008-bind-credentials-to-the-application.md) records decisions 1-19
  (credentials bound to the application, pool settings, multi-pool mode, `client_id` amending ADR 0007) and is
  `accepted` since 2026-10-29. Do not edit an accepted ADR.
- Docs travel with the code: `CHANGELOG.md`, a `docs/changes/` note per phase, the upgrade guide, and the design/backlog kept true.
  Run `python3 -I .claude/skills/docs-architect/scripts/docs_lint.py docs`.

## Phases

### Phase 0: no migration (L0-1, 2, 3, 4, 5, 11, 12, 13 and the harness of 19)

Order, each step a green commit:
1. **Harness and red tests.** `identitytest.NewMultiPool`: pools P (applications X, Y) and Q (application Z), users in each, a
   `Driver` interface in neutral Go types, and the phase-0 rows of the attack matrix as failing tests.
2. **L0-12 errors.** `ErrApplicationMismatch`, `ErrNotMember`, `ErrNoApplication`, `ErrSharedScopeDenied` and a transport-neutral
   `Classify(err) Kind`; point `identitygin/errors.go` at it.
3. **L0-1 multi-pool mode.** `WithMultiPool`, a strict `scope.PoolSetting`, `WithRequiredPool` on the `auth` store,
   `scope.RequireApplication` and `ErrNoApplication`; `New` refuses a multi-pool config that leaves any of them off.
4. **L0-2 and L0-3 tokens.** `client_id` claim and `Claims.AuthorizedParty`, `RequireApplication` on `KeyedIssuer`, the older `Issuer`
   made application-aware or refused in multi-pool, `jwt.Verifier.ValidateAccessFor` with the JWKS cache, one issuer conformance
   test run against every issuer. No compatibility window: a token without `client_id` is refused in strict mode. Add the pool filter
   to `IsAccessTokenActive` (the application filter comes with phase 1).
5. **L0-4 membership.** `Deps.Entry` (`tenancy.CanEnter`) called by login, 2FA completion, OAuth, passkey, magic link, email code
   and refresh.
6. **L0-5 lifecycle.** Refuse `RepointApplication` in multi-pool; tombstone the code on delete.
7. **L0-11 WebAuthn.** `webauthn.Router` implementing `ContextWebAuthnPort`.
8. **L0-13 audit and observer.** Events for cross-application refusal, membership refusal and a pooled call without a pool.
9. **Docs.** `docs/changes/` note, CHANGELOG, the multi-pool operation guide (first version), the design updated if a claim changed.

**Status 2026-10-29: done** (change note `changes/2026-10-29-multi-pool-phase-0.md`, guide
`guides/multi-pool-operations.md`). The matrix is green over the memory adapter, Postgres with the RLS setting off
and Postgres with it on (the test database does not enable the policies). Deferred to phase 1: every credential
row bound to `app_id`/`shared`, the session and PAT scopes, and the ceremony payloads. Deferred to phase 2: the
`FORCE` policies and the deploy gates.

### Phase 1: migrations 040 and 041 (done 2026-10-29; see the phase-1 and residuals change notes)

Status: migration 040, the credential bindings, the pool settings, the approval flow, the
PAT scope, the scoped ceremonies, the revocation port and its concrete adapter
(`identity.NewCredentialRevoker`), the end-to-end magic-link, trusted-device, pending
2FA, OAuth and WebAuthn rows of the matrix, and the one-transaction approval apply are in.
Migration 041 extends the Postgres `ott_kind` enum with `magic_link` and `email_code`, so
the email sign-in flows store their tokens. (L0-6, 7, 8, 22 and the identity-side of 20)

Needs the two open questions of the design closed (S10 and the reading of the reference layout), and ADR 0008 accepted (2026-10-29). Decided: the legacy client-id policy (option C) and `identityclient` as its own module.
1. Migration `040`: `app_id` (+ `shared`) on `refresh_tokens`, `access_tokens`, `one_time_tokens`, `trusted_devices`,
   `personal_access_tokens`, composite FK `(app_id, pool_id)` to `applications`; `user_pools.session_scope`, `pat_scope_max`,
   `allow_shared`; `applications.isolated`; `pool_setting_approvals` (the pending widening request and its
   `required_approvals` snapshot) and `pool_setting_approval_votes` (one row per approver, unique per request), both with
   `pool_id`, a composite FK and an RLS policy. Backfill: a pool with one live application gives it to its credentials;
   elsewhere the live ones are revoked. The forced sign-in is accepted.
1b. Migration `041`: extend `ott_kind` with `magic_link` and `email_code`, so the email sign-in flows store their
   one-time tokens on Postgres.
2. Stores and use cases: `Refresh`, one-time-token consumption, trusted-device and PAT checks apply the acceptance rule of the
   design (one sentence); ceremonies (pre-auth, OAuth, WebAuthn, magic link) carry `(pool, app)` and compare on completion;
   the pre-auth value becomes `{user_id, app_id}`.
3. `tenancy.UpdatePoolSettings` and the delegated-administration guardrails (S10): ceilings that only narrow downwards, a fresh
   session to widen, and the library-owned approval flow for widening: `tenancy.WithRequiredApprovals(n)` (1 by default,
   2 for two-person), a pending request with a `required_approvals` snapshot, one vote per other administrator, no
   self-approval, apply once at the threshold in the same transaction as the audit and the revokes, rejection and
   expiry applying nothing; the system application and reserved codes protected, audit with old and new value, revoke on
   narrowing and on `isolated`; the exported permission codes.
4. L0-8: revoke on membership or scope change.
5. `storetest` isolation cases for the new columns; the phase-1 rows of the matrix green; upgrade notes for the forced sign-in.

### Phase 2: gates and the `auth` store (L0-9, 14, 15)

Status: L0-9 is done (2026-10-29, [change note](../changes/2026-10-29-auth-store-pool-filters.md)):
`auth` filters by pool in Go, the memory adapter models pools, the conformance suite and the
matrix cover cross-pool ids with the RLS setting on and off. L0-14 is done (2026-10-29,
[change note](../changes/2026-10-29-host-map-and-application-source.md)): `identitygin`
exposes `HostApplication`/`HostMap`, the `ApplicationSource` port, the S1
`StaticApplicationSource` and `NewHostMapFromSource`; the transport never reads the database.
L0-15 is done (2026-10-29, [change note](../changes/2026-10-29-deploy-gates.md)): `identity validate
--multi-pool` and `--mapping`, `FORCE ROW LEVEL SECURITY`, a repeatable `enable.sql` composed by schema
area, and `tenancy.ApplicationRef`/`Application.Verify` with the platform lookup. The state is read from the
Postgres catalog, not from a version table. The one design finding: the stock command cannot see the service
wiring (see the change note). Phase 2 is closed.

The host map is host → application, not a business tenant. A pool is the identity directory and
data boundary; an organization (`org/`) or a deployment grouping is the business-tenant layer.
`identitygin` never reads the database: S1 keeps `host → app id` in configuration and validates
`code`/`pool` at deploy, S2/S3 (optional, later) read the row through an application source.

### Phase 3: service accounts, transports, v3 (L0-10, 16, 17, 18 and the rest of 20)

Status: L0-10 is done in this repo (2026-10-29, [lifecycle](../changes/2026-10-29-service-account-lifecycle.md)): prefixed client ids,
rotation overlap, `RevokeAllForApplication`, the legacy migration and command, `ServiceTokens`. Remaining: the caller side and the token
endpoint of `identitygin` with the reference layout under level 0; the new modules `identityconnect` and `identitygrpc` (interceptors, error
mapper, metadata helpers, no message types); `identityclient` checks `client_id`; `oauth.yaml` and the additive `identity.v1` changes in
`contracts`; the conformance suite through a `Driver` (L0-19); the strict mode as the v3 default.

## Cross-repo hand-offs

| Repo | Work | When |
|---|---|---|
| `contracts` | additive `identity.v1` changes, `oauth.yaml` | phase 1 and 3 |
| `identity-service` | migrate onto the library: delete its service-account wrapper, `Tokens` and `callerauth`; `/oauth/token` over `ServiceToken`; keep its `identity.v1` servers | phase 3 |
| `identityclient` | check the token's `client_id`, surface the new error reasons | phase 3 |
| consumers (finance, ralvagym, repuestos, notifier) | mount `HostMap`, delete ad-hoc host-map code, audit who sets `scope.WithPool` and `WithApplication`, two-pool end-to-end tests | after phase 0, again after phase 3 |

## Exit criteria

- [ ] The attack matrix of the design is green on the memory and Postgres adapters, with RLS on and off.
- [ ] Multi-pool mode refuses to start with any piece of L0-1 off, and `identity validate --multi-pool` fails closed.
- [ ] A refresh token, PAT, one-time token, trusted-device cookie and ceremony of application X is refused by application Y, by default.
- [ ] A user outside an invite-only application cannot sign in or refresh there.
- [ ] A service account of a non-default pool obtains a token and is scoped to its own application and pool.
- [ ] `task check`, `task test:integration` and the docs linter pass; the library imports no generated contract.
- [ ] CHANGELOG, change notes, upgrade guide and ADR 0008 accepted (2026-10-29); the backlog items closed with their dates.

## Risks

- The forced sign-in lands on every consumer at once: coordinate the deploy and say so in the release notes.
- `FORCE ROW LEVEL SECURITY` can lock out a role that owns the tables today: test the role setup before documenting it.
- A new column on five token tables is a hot-path change: measure `Refresh` and the active-token check before and after.
- The design is unrun: expect a few corrections while implementing, and fix the design when one appears.
