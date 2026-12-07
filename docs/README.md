# Documentation

Index and conventions for this folder. One doc type per folder; the folder and the
frontmatter `status` tell you the state.

| Folder | Holds |
|---|---|
| adr/ | Architecture decisions, numbered, immutable once accepted |
| backlog/ | inbox.md, one file per project, done/ per month |
| ideas/ plans/ designs/ | The path from thought to build |
| reviews/ changes/ | Dated records; never rewritten |
| guides/ methodology/ | Living procedures and working rules |
| templates/ archive/ | Doc templates; finished or obsolete docs |

Rules: frontmatter on every doc; relative links; drafts older than 2 months are promoted
or deleted; moving a file changes its state.
Routine: capture daily, triage weekly, prune monthly.
Check: `python3 <skill>/scripts/docs_lint.py docs`

## Index

## adr/

| Date | Doc | Status |
|---|---|---|
| 2026-10-26 | [Optional features are modules: their own slice, ports and migrations](adr/0001-feature-modules-own-slice-ports-and-migrations.md) | accepted |
| 2026-10-26 | [An `accounts` table for federated sign-in; password and TOTP stay on `users`](adr/0002-accounts-table-for-federated-sign-in.md) | accepted |
| 2026-10-26 | [One outbox kit for jobs and events, port first](adr/0003-shared-outbox-kit.md) | proposed |
| 2026-10-27 | [OAuth sign-in: server-held state, a browser binding, no 2FA bypass, sign-up off by default](adr/0004-oauth-sign-in-trust-model.md) | accepted |
| 2026-10-27 | [Publish the Go libraries under a vanity import path on an owned domain](adr/0005-vanity-import-path-and-publication.md) | proposed |
| 2026-10-28 | [A transaction port for use cases that span stores](adr/0006-transaction-port-for-use-cases.md) | accepted |
| 2026-10-29 | [Resolve the tenant at the edge, never from the token](adr/0007-resolve-the-tenant-at-the-edge.md) | accepted |
| 2026-10-29 | [Bind every credential to the application, and make multi-pool a mode](adr/0008-bind-credentials-to-the-application.md) | accepted |
| 2026-10-29 | [A tenant above the pool: the customer boundary and delegated administration](adr/0009-tenants-above-pools.md) | accepted |
| 2026-10-30 | [Implementing the tenant layer: the root's identity, the bootstrap, and measuring before constraining](adr/0010-tenant-layer-implementation-decisions.md) | accepted |
| 2026-11-01 | [The outbox kit as built: Relay and Queue, and where it departs from ADR 0003](adr/0011-outbox-as-built.md) | proposed |
| 2026-12-03 | [Crypto agility and post-quantum adoption](adr/0012-crypto-agility-and-post-quantum-adoption.md) | accepted |
| 2026-12-07 | [Split the ML-DSA-65 access token over two cookies](adr/0013-split-the-ml-dsa-access-token-over-two-cookies.md) | accepted |

## archive/

| Date | Doc | Status |
|---|---|---|
| 2026-07-04 | [`webplatform` — Requirements for the New Sibling Repo](archive/2026-07-04-webplatform-repo-spec.md) | obsolete |

## changes/

| Date | Doc | Status |
|---|---|---|
| 2026-12-07 | [Post-quantum cookie and transport decisions](changes/2026-12-07-post-quantum-cookie-and-transport-decisions.md) | done |
| 2026-11-02 | [Personal access tokens with permission scopes](changes/2026-11-02-pat-permission-scopes.md) | active |
| 2026-11-02 | [Domain events through the outbox: the v1 catalog](changes/2026-11-02-identity-events-through-outbox.md) | active |
| 2026-11-01 | [A freshness window per sensitive action](changes/2026-11-01-fresh-windows.md) | done |
| 2026-10-27 | [Account linking for a signed-in user (B2)](changes/2026-10-27-account-linking.md) | done |
| 2026-10-27 | [The accounts table and the sign-in-methods view](changes/2026-10-27-accounts-table.md) | done |
| 2026-10-27 | [Argon2id password hasher](changes/2026-10-27-argon2id-hasher.md) | done |
| 2026-10-27 | [Email change needs a fresh session and tells the old address](changes/2026-10-27-email-change-hardening.md) | done |
| 2026-10-27 | [Magic link and email code sign-in (B3)](changes/2026-10-27-email-sign-in.md) | done |
| 2026-10-27 | [Per-flow request-rate limits (C3)](changes/2026-10-27-flow-limits.md) | done |
| 2026-10-27 | [In-process hooks on the use cases (A3a)](changes/2026-10-27-hooks.md) | done |
| 2026-10-27 | [identitygin: the email-change and impersonation routes](changes/2026-10-27-identitygin-email-change-and-impersonation-routes.md) | done |
| 2026-10-27 | [Impersonation with an act claim](changes/2026-10-27-impersonation.md) | done |
| 2026-10-27 | [Key versions for the SecretBox and the ceremony signing key](changes/2026-10-27-key-versions.md) | done |
| 2026-10-27 | [OAuth/OIDC sign-in (B1)](changes/2026-10-27-oauth-sign-in.md) | done |
| 2026-10-27 | [The options constructor: New takes Deps and options](changes/2026-10-27-options-constructor.md) | done |
| 2026-10-27 | [Password policy: breached and denied passwords](changes/2026-10-27-password-policy.md) | done |
| 2026-10-27 | [A grace window for refresh tokens used twice at once](changes/2026-10-27-refresh-reuse-grace.md) | done |
| 2026-10-27 | [Session freshness: auth_time and RequireFresh](changes/2026-10-27-session-freshness.md) | done |
| 2026-10-27 | [Suspension with a reason and an end](changes/2026-10-27-suspension-details.md) | done |
| 2026-10-27 | [Vulnerability scan and leak check in the gate](changes/2026-10-27-vuln-and-leak-gate.md) | done |
| 2026-10-28 | [The PHC strings agree with the reference Argon2id implementation](changes/2026-10-28-argon2id-reference-check.md) | done |
| 2026-10-28 | [Append-only audit trail for the application role](changes/2026-10-28-audit-append-only-roles.md) | done |
| 2026-10-28 | [The audit trail is per pool](changes/2026-10-28-audit-events-per-pool.md) | done |
| 2026-10-28 | [The backup-code pepper can be rotated](changes/2026-10-28-backup-code-pepper-rotation.md) | done |
| 2026-10-28 | [`identity validate` checks a deployment from outside the service](changes/2026-10-28-cli-validate.md) | done |
| 2026-10-28 | [Three more values are configurable](changes/2026-10-28-configurable-limits.md) | done |
| 2026-10-28 | [Sign in with a passkey, no email first](changes/2026-10-28-discoverable-passkey-login.md) | done |
| 2026-10-28 | [The email entry points canonicalize the address once](changes/2026-10-28-email-boundaries.md) | done |
| 2026-10-28 | [`users.email` and `pending_email` are `text`, kept lower case by a trigger](changes/2026-10-28-email-column-text.md) | done |
| 2026-10-28 | [The canonical email form lives in the email kit](changes/2026-10-28-email-kit-canonical.md) | done |
| 2026-10-28 | [The stored email is normalized once](changes/2026-10-28-email-normalization.md) | done |
| 2026-10-28 | [Passkey management routes; the passkey logins fire the hooks](changes/2026-10-28-identitygin-passkey-routes.md) | done |
| 2026-10-28 | [An impersonation target can be refused by policy](changes/2026-10-28-impersonation-policy.md) | done |
| 2026-10-28 | [The impersonation token can live less than an access token](changes/2026-10-28-impersonation-ttl.md) | done |
| 2026-10-28 | [The legacy data is counted before its readers are retired](changes/2026-10-28-legacy-data-report.md) | done |
| 2026-10-28 | [The login lockout key includes the client IP](changes/2026-10-28-login-lockout-key.md) | done |
| 2026-10-28 | [Optional slices own their schema; `migrate` applies them](changes/2026-10-28-migration-contract.md) | done |
| 2026-10-28 | [The observer reports the second factor and the hasher's duration](changes/2026-10-28-observer-second-half.md) | done |
| 2026-10-28 | [The use cases report telemetry through an Observer](changes/2026-10-28-observer.md) | done |
| 2026-10-28 | [Passkey sign-ins fire the login hooks](changes/2026-10-28-passkey-login-hooks.md) | done |
| 2026-10-28 | [How many password hashes are still bcrypt](changes/2026-10-28-password-hash-report.md) | done |
| 2026-10-28 | [A password cannot contain the account's identity](changes/2026-10-28-password-identity-check.md) | done |
| 2026-10-28 | [A stored password is re-checked in the background](changes/2026-10-28-password-recheck.md) | done |
| 2026-10-28 | [The deprecated APIs are gone for v3](changes/2026-10-28-remove-deprecated-apis.md) | done |
| 2026-10-28 | [A pool can be required, and the lockout is per pool](changes/2026-10-28-require-pool-and-pooled-lockout.md) | done |
| 2026-10-28 | [Row-level security by pool (opt-in)](changes/2026-10-28-row-level-security.md) | done |
| 2026-10-28 | [sqlc configs see only their slice's tables](changes/2026-10-28-sqlc-scoped-to-slices.md) | done |
| 2026-10-28 | [sqlc: the user slice lists its own migrations](changes/2026-10-28-sqlc-user-slice.md) | done |
| 2026-10-28 | [A step-up challenge caps login guessing per address](changes/2026-10-28-step-up-challenge.md) | done |
| 2026-10-28 | [The Postgres stores join a transaction carried by the context](changes/2026-10-28-stores-over-context-db.md) | done |
| 2026-10-28 | [The suspensions with an end get a sweep, a filter and a hook](changes/2026-10-28-suspension-leftovers.md) | done |
| 2026-10-28 | [A remembered device skips the second factor](changes/2026-10-28-trusted-devices.md) | done |
| 2026-10-28 | [User reads and writes by id are scoped to the pool](changes/2026-10-28-user-store-pool-scoped-by-id.md) | done |
| 2026-10-29 | [The host → application map in the database](changes/2026-10-29-application-hosts.md) | done |
| 2026-10-29 | [L0-9: the auth store filters by pool in Go, not only with RLS](changes/2026-10-29-auth-store-pool-filters.md) | done |
| 2026-10-29 | [The child rows carry their pool, and the stores filter on it](changes/2026-10-29-child-rows-carry-their-pool.md) | done |
| 2026-10-29 | [L0-15: the deploy gates](changes/2026-10-29-deploy-gates.md) | done |
| 2026-10-29 | [Every tenant row carries its pool](changes/2026-10-29-every-tenant-row-carries-its-pool.md) | done |
| 2026-10-29 | [L0-14: the host map and the application source](changes/2026-10-29-host-map-and-application-source.md) | done |
| 2026-10-29 | [Multi-pool hardening, phase 0: no application acts as another](changes/2026-10-29-multi-pool-phase-0.md) | done |
| 2026-10-29 | [Multi-pool hardening, phase 1 residuals: the revoker, the ceremony rows and one-transaction approvals](changes/2026-10-29-multi-pool-phase-1-residuals.md) | done |
| 2026-10-29 | [Multi-pool hardening, phase 1: the credential knows its application](changes/2026-10-29-multi-pool-phase-1.md) | done |
| 2026-10-29 | [The platform role is proved and documented; the prefix search and the write path are measured](changes/2026-10-29-rls-platform-role-and-cost.md) | done |
| 2026-10-29 | [L0-10, first piece: the pool-prefixed client id](changes/2026-10-29-service-account-client-ids.md) | done |
| 2026-10-29 | [L0-10: the service-account lifecycle in the library](changes/2026-10-29-service-account-lifecycle.md) | done |
| 2026-10-30 | [The diagram tool is repokit's](changes/2026-10-30-adopt-repokit-diagrams.md) | done |
| 2026-10-30 | [Migration 051: the root flag, the audit trail and the suspension reason](changes/2026-10-30-platform-and-audit-guards.md) | done |
| 2026-10-30 | [The platform credential is checked too: three new `validate` gates](changes/2026-10-30-platform-pair-checks.md) | done |
| 2026-10-30 | [Pool-level suspension](changes/2026-10-30-pool-suspension.md) | done |
| 2026-10-31 | [The module path moves to `go.ralva.dev/identity/v3`](changes/2026-10-31-module-path-v3.md) | done |
| 2026-10-30 | [A pool carries its tenant, and the tenant is derived from it](changes/2026-10-30-pool-tenant-and-scope.md) | done |
| 2026-10-30 | [`tenancy` becomes `org`](changes/2026-10-30-rename-tenancy-to-org.md) | done |
| 2026-10-30 | [A platform action on a tenant leaves a trail in both pools](changes/2026-10-30-tenant-audit.md) | done |
| 2026-10-30 | [The ceilings of a tenant are the platform's: migration 049 guards the `tenants` row](changes/2026-10-30-tenant-ceiling-guard.md) | done |
| 2026-10-30 | [`EnsureRoot` seeds the root tenant, and `EnsureRootAdmin` is the shared bootstrap](changes/2026-10-30-ensure-root.md) | done |
| 2026-10-30 | [The root tenant cannot be suspended](changes/2026-10-30-root-tenant-not-suspendable.md) | done |
| 2026-10-30 | [An audit of the shape of pool and application codes](changes/2026-10-30-code-shape-audit.md) | done |
| 2026-10-30 | [The tenant matrix rows run under the real policies](changes/2026-10-30-tenant-matrix-real-policies.md) | done |
| 2026-10-30 | [The go-architect style guards run in the gate and in CI](changes/2026-10-30-style-guards.md) | done |
| 2026-10-30 | [The tenant is an entity with a store of its own](changes/2026-10-30-tenant-entity.md) | done |
| 2026-10-30 | [Migration 052: a deletion is final, the tenant code has a shape, an application stays in its tenant](changes/2026-10-30-tenant-integrity-guards.md) | done |
| 2026-10-30 | [The tenant lifecycle: one transaction to create, one rule to delete](changes/2026-10-30-tenant-lifecycle.md) | done |
| 2026-10-30 | [The tenant attack rows, in memory and on Postgres](changes/2026-10-30-tenant-matrix.md) | done |
| 2026-10-30 | [The permission catalog: `system:*` for the root tenant, `resource:action` for the rest](changes/2026-10-30-tenant-permissions.md) | done |
| 2026-10-30 | [The quota holds for every writer: migration 050 guards the insert](changes/2026-10-30-tenant-quota-guard.md) | done |
| 2026-10-30 | [Tenant quotas are counted under the tenant row lock](changes/2026-10-30-tenant-quotas.md) | done |
| 2026-10-30 | [Stored tenant counters are rejected](changes/2026-10-30-reject-stored-counters.md) | done |
| 2026-10-30 | [A tenant can rename itself: `RenameTenant`](changes/2026-10-30-tenant-rename.md) | done |
| 2026-10-30 | [The tenant on the context, and its row-level security](changes/2026-10-30-tenant-scope-and-rls.md) | done |
| 2026-10-30 | [A tenant suspension and resume are one statement](changes/2026-10-30-tenant-suspension-atomic.md) | done |
| 2026-10-30 | [The tenants schema (migration 048)](changes/2026-10-30-tenants-schema.md) | done |
| 2026-10-30 | [The operator bootstrap belongs to the deployment, not to the CLI](changes/2026-10-30-bootstrap-in-the-consumer.md) | done |
| 2026-10-30 | [An audit of the tenants that already pass their quota ceiling](changes/2026-10-30-tenant-quota-audit.md) | done |
| 2026-10-30 | [`identity audit`: the two read-only audits, run from the CLI](changes/2026-10-30-cli-audit.md) | done |
| 2026-10-30 | [Migration 053: the pool and application codes have a shape](changes/2026-10-30-code-shape-guards.md) | done |

## designs/

| Date | Doc | Status |
|---|---|---|
| 2026-06-19 | [`identity` — Architecture & Build Specification](designs/2026-06-19-identity-architecture-spec.md) | active |
| 2026-07-04 | [WebAuthn / Biometric Login — Extension Spec for `identity`](designs/2026-07-04-webauthn-extension.md) | active |
| 2026-09-28 | [Personal Access Tokens (`pat/`)](designs/2026-09-28-personal-access-tokens.md) | active |
| 2026-10-10 | [App-scoped identity: hybrid RBAC across apps (2026-10-10)](designs/2026-10-10-app-scoped-rbac-hybrid.md) | active |
| 2026-10-10 | [identity proto module sketch: public + internal (2026-10-10)](designs/2026-10-10-identity-proto-module-sketch.md) | draft |
| 2026-10-27 | [Account linking for a signed-in user (B2)](designs/2026-10-27-account-linking.md) | active |
| 2026-10-27 | [Magic link and email code sign-in (B3)](designs/2026-10-27-email-sign-in.md) | active |
| 2026-10-27 | [OAuth/OIDC relying party (B1)](designs/2026-10-27-oauth-relying-party.md) | active |
| 2026-10-28 | [Tenant isolation between pools: threat model and options](designs/2026-10-28-tenant-isolation-threat-model.md) | draft |
| 2026-10-29 | [How identity can be deployed and consumed](designs/2026-10-29-deployment-and-consumption-models.md) | draft |
| 2026-10-29 | [Multi-pool hardening: no application acts as another](designs/2026-10-29-multi-pool-hardening.md) | draft |
| 2026-10-29 | [Which pool does a call act in? The flows that start from a secret](designs/2026-10-29-secret-lookups-and-the-pool.md) | draft |
| 2026-10-29 | [Host → application resolution at the edge: where the map comes from](designs/2026-10-29-tenant-resolution.md) | draft |
| 2026-10-29 | [Tenants above pools: the customer boundary and delegated administration](designs/2026-10-29-tenants-above-pools.md) | active |
| 2026-10-31 | [`outbox` and `notifier` as libraries: what the notifier is today and the split](designs/2026-10-31-outbox-and-notifier-libraries.md) | draft |
| 2026-11-01 | [River or our own Queue for the notifier's job queue](designs/2026-11-01-river-vs-own-queue.md) | draft |
| 2026-11-01 | [Identity domain events through `outbox`](designs/2026-11-01-identity-events-through-outbox.md) | draft |
| 2026-11-01 | [Identity durable mail through `outbox.Queue`](designs/2026-11-01-identity-durable-mail-through-outbox.md) | draft |
| 2026-12-04 | [ML-DSA access tokens: prototype and measurements](designs/2026-12-04-ml-dsa-token-prototype.md) | active |

## guides/

| Date | Doc | Status |
|---|---|---|
| 2026-07-04 | [WebAuthn / Passkeys — Web Integration Guide](guides/webauthn-passkeys.md) | active |
| 2026-10-28 | [Upgrading the consumers to identity v3](guides/upgrading-consumers.md) | active |
| 2026-10-29 | [Operating identity with more than one pool](guides/multi-pool-operations.md) | active |
| 2026-10-29 | [Operating identity with row-level security](guides/row-level-security.md) | active |
| 2026-10-30 | [The privilege model: root, system, platform and the database roles](guides/privilege-model.md) | active |
| 2026-12-04 | [Crypto rotation and migration runbook](guides/crypto-rotation-and-migration.md) | active |
| 2026-12-03 | [Post-quantum cryptography and AI risk to cryptography](guides/post-quantum-and-ai-cryptography-risk.md) | active |
| 2026-12-07 | [Sessions, tokens and hybrid encryption](guides/sessions-tokens-and-hybrid-encryption.md) | active |

## ideas/

| Date | Doc | Status |
|---|---|---|
| 2026-10-26 | [Identity as a framework: modules, hooks, endpoints defined once](ideas/2026-10-26-identity-as-a-framework.md) | draft |
| 2026-10-26 | [Kit strategy: families, stability, and what to extract next](ideas/2026-10-26-kit-strategy.md) | draft |
| 2026-10-29 | [Organization memberships inside a shared pool (shelved)](ideas/2026-10-29-org-memberships.md) | draft |
| 2026-11-01 | [An `audit` kit: the durable fact trail two apps keep rewriting](ideas/2026-11-01-audit-kit.md) | draft |
| 2026-11-01 | [A `cache` kit: cache-aside over Valkey, before the second copy appears](ideas/2026-11-01-cache-kit.md) | draft |
| 2026-11-01 | [An `obs` kit: one logging, metrics and tracing setup for every process](ideas/2026-11-01-obs-kit.md) | draft |

## plans/

| Date | Doc | Status |
|---|---|---|
| 2026-10-26 | [Better Auth adoption: everything that is left](plans/2026-10-26-better-auth-adoption.md) | draft |
| 2026-10-27 | [Publish the Go ecosystem under go.ralva.dev](plans/2026-10-27-publish-the-ecosystem.md) | draft |
| 2026-10-28 | [Tenant isolation rollout](plans/2026-10-28-tenant-isolation-rollout.md) | draft |
| 2026-10-29 | [Multi-pool hardening: execution plan](plans/2026-10-29-multi-pool-hardening.md) | draft |
| 2026-11-01 | [`obs` kit: extraction and adoption plan](plans/2026-11-01-obs-kit-extraction.md) | draft |
| 2026-11-01 | [`audit` kit: extraction and adoption plan](plans/2026-11-01-audit-kit-extraction.md) | draft |
| 2026-12-04 | [Security and post-quantum roadmap](plans/2026-12-04-security-and-post-quantum-roadmap.md) | active |

## reviews/

| Date | Doc | Status |
|---|---|---|
| 2026-07-01 | [Code Review Checklist — Cross-Project Feedback Applicability (2026-06-30)](reviews/2026-07-01-review-checklist.md) | done |
| 2026-07-13 | [SQL Schema Review (2026-07-13)](reviews/2026-07-13-sql-schema-review.md) | done |
| 2026-10-10 | [Contract-first (archived) vs in-process (active): what to adopt (2026-10-10)](reviews/2026-10-10-contract-first-vs-in-process.md) | done |
| 2026-10-18 | [Token purge review (R86)](reviews/2026-10-18-token-purge-review.md) | done |
| 2026-10-26 | [Better Auth comparison: what to adopt, extend or leave (2026-10-26)](reviews/2026-10-26-better-auth-comparison.md) | done |
| 2026-10-27 | [identitygin audit: origins, CSRF, cookies, client IP, email change (C4)](reviews/2026-10-27-identitygin-audit.md) | done |
| 2026-11-01 | [Reuse audit across the repos: duplicated code and kits to extend](reviews/2026-11-01-reuse-audit.md) | done |

