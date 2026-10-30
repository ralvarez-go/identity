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
| 2026-10-27 | [Publish the Go libraries under a vanity import path on an owned domain](adr/0005-vanity-import-path-and-publication.md) | proposed |
| 2026-10-27 | [OAuth sign-in: server-held state, a browser binding, no 2FA bypass, sign-up off by default](adr/0004-oauth-sign-in-trust-model.md) | accepted |
| 2026-10-28 | [A transaction port for use cases that span stores](adr/0006-transaction-port-for-use-cases.md) | accepted |
| 2026-10-29 | [Resolve the tenant at the edge, never from the token](adr/0007-resolve-the-tenant-at-the-edge.md) | accepted |
| 2026-10-29 | [Bind every credential to the application, and make multi-pool a mode](adr/0008-bind-credentials-to-the-application.md) | accepted |
| 2026-10-29 | [A tenant above the pool: the customer boundary and delegated administration](adr/0009-tenants-above-pools.md) | accepted |

## archive/

| Date | Doc | Status |
|---|---|---|
| 2026-07-04 | [`webplatform` — Requirements for the New Sibling Repo](archive/2026-07-04-webplatform-repo-spec.md) | obsolete |

## changes/

| Date | Doc | Status |
|---|---|---|
| 2026-10-27 | [The options constructor: New takes Deps and options](changes/2026-10-27-options-constructor.md) | done |
| 2026-10-27 | [The accounts table and the sign-in-methods view](changes/2026-10-27-accounts-table.md) | done |
| 2026-10-27 | [Session freshness: auth_time and RequireFresh](changes/2026-10-27-session-freshness.md) | done |
| 2026-10-28 | [Optional slices own their schema; migrate applies them](changes/2026-10-28-migration-contract.md) | done |
| 2026-10-28 | [Passkey sign-ins fire the login hooks](changes/2026-10-28-passkey-login-hooks.md) | done |
| 2026-10-28 | [Passkey management routes; the passkey logins fire the hooks](changes/2026-10-28-identitygin-passkey-routes.md) | done |
| 2026-10-28 | [The login lockout key includes the client IP](changes/2026-10-28-login-lockout-key.md) | done |
| 2026-10-28 | [Row-level security by pool (opt-in)](changes/2026-10-28-row-level-security.md) | done |
| 2026-10-28 | [`users.email` and `pending_email` are `text`, kept lower case by a trigger](changes/2026-10-28-email-column-text.md) | done |
| 2026-10-29 | [The platform role is proved and documented; the prefix search and the write path are measured](changes/2026-10-29-rls-platform-role-and-cost.md) | done |
| 2026-10-29 | [The child rows carry their pool, and the stores filter on it](changes/2026-10-29-child-rows-carry-their-pool.md) | done |
| 2026-10-29 | [Every tenant row carries its pool](changes/2026-10-29-every-tenant-row-carries-its-pool.md) | done |
| 2026-10-29 | [Multi-pool phase 1: the revoker, the ceremony rows and one-transaction approvals](changes/2026-10-29-multi-pool-phase-1-residuals.md) | done |
| 2026-10-29 | [L0-9: the auth store filters by pool in Go, not only with RLS](changes/2026-10-29-auth-store-pool-filters.md) | done |
| 2026-10-29 | [L0-14: the host map and the application source](changes/2026-10-29-host-map-and-application-source.md) | done |

## designs/

| Date | Doc | Status |
|---|---|---|
| 2026-06-19 | [`identity` — Architecture & Build Specification](designs/2026-06-19-identity-architecture-spec.md) | active |
| 2026-07-04 | [WebAuthn / Biometric Login — Extension Spec for `identity`](designs/2026-07-04-webauthn-extension.md) | active |
| 2026-09-28 | [Personal Access Tokens (`pat/`)](designs/2026-09-28-personal-access-tokens.md) | active |
| 2026-10-10 | [App-scoped identity: hybrid RBAC across apps (2026-10-10)](designs/2026-10-10-app-scoped-rbac-hybrid.md) | draft |
| 2026-10-10 | [identity proto module sketch: public + internal (2026-10-10)](designs/2026-10-10-identity-proto-module-sketch.md) | draft |
| 2026-10-27 | [OAuth/OIDC relying party (B1)](designs/2026-10-27-oauth-relying-party.md) | active |
| 2026-10-27 | [Account linking for a signed-in user (B2)](designs/2026-10-27-account-linking.md) | active |
| 2026-10-27 | [Magic link and email code sign-in (B3)](designs/2026-10-27-email-sign-in.md) | active |
| 2026-10-28 | [Tenant isolation between pools: threat model and options](designs/2026-10-28-tenant-isolation-threat-model.md) | draft |
| 2026-10-29 | [Which pool does a call act in? The flows that start from a secret](designs/2026-10-29-secret-lookups-and-the-pool.md) | draft |
| 2026-10-29 | [Host → application resolution at the edge: where the map comes from](designs/2026-10-29-tenant-resolution.md) | draft |
| 2026-10-29 | [How identity can be deployed and consumed](designs/2026-10-29-deployment-and-consumption-models.md) | draft |
| 2026-10-29 | [Tenants above pools: the customer boundary and delegated administration](designs/2026-10-29-tenants-above-pools.md) | draft |

## guides/

| Date | Doc | Status |
|---|---|---|
| 2026-07-04 | [WebAuthn / Passkeys — Web Integration Guide](guides/webauthn-passkeys.md) | active |
| 2026-10-28 | [Upgrading the consumers to identity v3](guides/upgrading-consumers.md) | active |
| 2026-10-29 | [Operating identity with row-level security](guides/row-level-security.md) | active |
| 2026-10-30 | [The privilege model: root, system, platform and the database roles](guides/privilege-model.md) | active |

## ideas/

| Date | Doc | Status |
|---|---|---|
| 2026-10-26 | [Identity as a framework: modules, hooks, endpoints defined once](ideas/2026-10-26-identity-as-a-framework.md) | draft |
| 2026-10-26 | [Kit strategy: families, stability, and what to extract next](ideas/2026-10-26-kit-strategy.md) | draft |
| 2026-10-29 | [Organization memberships inside a shared pool (shelved)](ideas/2026-10-29-org-memberships.md) | draft |

## plans/

| Date | Doc | Status |
|---|---|---|
| 2026-10-26 | [Better Auth adoption: everything that is left](plans/2026-10-26-better-auth-adoption.md) | draft |
| 2026-10-27 | [Publish the Go ecosystem under go.ralvarez.dev](plans/2026-10-27-publish-the-ecosystem.md) | draft |
| 2026-10-28 | [Tenant isolation rollout](plans/2026-10-28-tenant-isolation-rollout.md) | draft |

## reviews/

| Date | Doc | Status |
|---|---|---|
| 2026-07-01 | [Code Review Checklist — Cross-Project Feedback Applicability (2026-06-30)](reviews/2026-07-01-review-checklist.md) | done |
| 2026-07-13 | [SQL Schema Review (2026-07-13)](reviews/2026-07-13-sql-schema-review.md) | done |
| 2026-10-10 | [Contract-first (archived) vs in-process (active): what to adopt (2026-10-10)](reviews/2026-10-10-contract-first-vs-in-process.md) | done |
| 2026-10-18 | [Token purge review (R86)](reviews/2026-10-18-token-purge-review.md) | done |
| 2026-10-26 | [Better Auth comparison: what to adopt, extend or leave (2026-10-26)](reviews/2026-10-26-better-auth-comparison.md) | done |

