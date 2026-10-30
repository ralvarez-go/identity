# identity backlog

Sequencing and blockers: [Better Auth adoption plan](../plans/2026-10-26-better-auth-adoption.md).
Origin of the first batch: [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md).
Phase letters (A to E) refer to the plan.

## Doing

D1, A2, A4, A5, C8 (keys), C4, A3a, C3, B1, B2, B3 and most of C closed on 2026-10-27 and 2026-10-28: password policy, Argon2id, suspension details, impersonation, email-change hardening, the refresh grace window, the `govulncheck` and `goleak` gate, usernameless passkey sign-in, and the `identitygin` routes and hardening (see [done/2026-10.md](done/2026-10.md)). On 2026-10-28 the module migration contract (ADR 0001), the `identitygin` passkey management routes and the passkey login hooks, the lockout key split by address and client IP, the step-up challenge that caps guessing per address, the suspension sweep, filter and hook, the configurability leftovers, the impersonation token lifetime and target policy, the password-hash report, the backup-code pepper rotation, the password identity check (with the live HIBP run), the background breach re-check of a stored password (migration 030, the sign-in flag), the single stored form of an email address (now owned by the `email` kit and applied at every entry point), the legacy-data report, the transaction-port ADR and the sqlc configs scoped to four slices, the removal of the APIs deprecated for v3 (with the sqlc/archtest cleanup and the dead helpers), the Observer port and its second half (the 2FA outcomes and the hasher timing), the `identityotel` module, the trusted devices (stores, service, routes, storetest and the end-to-end TOTP skip) and the consumer upgrade guide also closed. The rsk tooling bootstrap covered every repo in `libraries/go` and `libraries/web`, and the CLI (migrate, keys and validate) and the GitHub Actions CI landed, with every action pinned by SHA and a standard `.actrc` for the local runs. The `go-architect` skill gained the no-anonymous-interfaces check, was published as 1.12.0, and the 26 go repos moved their `.rsk` pins to it. A closing reading pass removed the duplicated account load, address fold, password-rule helper, CLI connector, span tail and capability interfaces the session had left (no behavior change). Tenant isolation followed on 2026-10-28: the user store scoped by id, the pool required on request, the per-pool lockout and audit trail, the append-only audit grant, ADR 0006 accepted with `pgkit` v0.10.0 and v0.11.0 published, and opt-in row-level security with its measurement (see [done/2026-10.md](done/2026-10.md)). Nothing from identity in those days is pushed or released.

On 2026-10-29 the tenant-isolation second part closed: the platform role of the policies is proved and documented, every tenant table carries `pool_id` (migrations 034-039) with a composite foreign key to its parent, every policy is one equality, and the `pat`, `serviceaccount` and `tenancy` stores filter by the pool on the context with `WithRequiredPool()`. That also closed two writes the schema used to allow (a role granted to a user of another pool, a role paired with another application's permission) and removed the last foreign-key gap on `user_roles`. The prefix search, a single-row write and 16 concurrent clients were measured. Tenant resolution then closed with [ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md) (the deployment declares host → application, the application row is the only source for its code and pool, the pool is never a token claim) and `identitygin.HostApplication`/`HostMap`/`Middleware`; three designs record the reasoning ([secret lookups](../designs/2026-10-29-secret-lookups-and-the-pool.md), [tenant resolution](../designs/2026-10-29-tenant-resolution.md) and [deployment and consumption models](../designs/2026-10-29-deployment-and-consumption-models.md)). Reading the code for that question turned up that the **application**, not the pool, is the remaining weak point: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md) is the plan for it. See [done/2026-10.md](done/2026-10.md).

On 2026-10-29 the [multi-pool hardening design](../designs/2026-10-29-multi-pool-hardening.md) fixed 19 decisions (credentials bound to the application with a pool-level session scope and a narrowing-only per-application flag, the pool id as the prefix of the service-account client id, delegated administration with ceilings that only narrow, the library never importing the owner's `identity.v1`, a forced sign-in at deploy accepted) and the [execution plan](../plans/2026-10-29-multi-pool-hardening.md) orders its 22 level-0 pieces in four phases. All of it is P1; phases 0, 1 and 2 are below, L0-10 and the pool suspension followed on 2026-10-30, and the rest of phase 3 waits in `Later`. Phase 1 closed its residuals on 2026-10-29: the concrete `CredentialRevoker`, the end-to-end ceremony rows, the one-transaction approval apply and migration 041 (`ott_kind` for magic link and email code). The new Postgres tests reuse the package fixtures (`insertTestPool`, `newAppInPool`, `insertApp`) and keep their repeated SQL in constants, and the go-architect pass typed `ApprovalVote.Decision` as `tenancy.ApprovalDecision` and replaced the matrix's test-only auth aggregation with the existing `auth` ports.

- [x] Multi-pool hardening, **phase 0, no migration**: the multi-pool mode (strict pool and application, `WithRequiredPool` on `auth`), tokens bound to the application (`client_id`, `RequireApplication`, the pool filter on the active-token check, the older issuer and the remote verifier brought in line), the membership gate at every sign-in point and at refresh, a repoint refused and the code tombstoned, the WebAuthn router per application, the error classification (`Classify`) and the audit of the new refusals, and the `identitytest.NewMultiPool` harness with the attack matrix red first  #identity  P1 — done 2026-10-29
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  design: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md)
  adr: [ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md)
  change: [phase 0](../changes/2026-10-29-multi-pool-phase-0.md), [guide](../guides/multi-pool-operations.md)
- [x] Multi-pool hardening, **phase 1 core (migration 040)**: `app_id` and `shared` on the five credential tables with composite foreign keys, the pool settings (`session_scope`, `pat_scope_max`, the platform ceiling `allow_shared`) and `applications.isolated`, ceremonies bound to `(pool, app)`, the backfill and the accepted forced sign-in, `tenancy.UpdatePoolSettings` with the delegated-administration guardrails (the library-owned `pool_setting_approvals`/`pool_setting_approval_votes` tables and `WithRequiredApprovals(n)`, 1 by default, 2 for two-person), revoke on membership or scope change, with ADR 0008 accepted on 2026-10-29  #identity  P1 — done 2026-10-29
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  design: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md)
  adr: [ADR 0008](../adr/0008-bind-credentials-to-the-application.md)
  change: [phase 1](../changes/2026-10-29-multi-pool-phase-1.md), [residuals](../changes/2026-10-29-multi-pool-phase-1-residuals.md)
- [x] Multi-pool hardening, **phase 2, deploy gates** (L0-9, L0-14 and L0-15, done 2026-10-29): `auth` filters every read and write by the pool in Go; `identitygin` exposes `HostApplication`/`HostMap` and the `ApplicationSource` port with no database read in the transport; `identity validate --multi-pool` (the application role through `--dsn`: tables enabled and forced, the expected `pool_isolation` policy and no other, the role neither owner nor `BYPASSRLS`, read from the catalog) and `--mapping` with `--platform-dsn` (id, code and pool against the `applications` rows) ship, with `tenancy.ApplicationRef`/`Application.Verify` and the platform lookup. `migrations/rls/enable.sql` runs `FORCE`, is repeatable and is composed by schema area (`rls.Area`). One design finding: the stock command cannot see the service wiring, which `identity.New` already enforces under `Config.MultiPool`  #identity  P1
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  design: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md), [row-level security guide](../guides/row-level-security.md)
  change: [L0-9 auth filters](../changes/2026-10-29-auth-store-pool-filters.md), [L0-14 host map](../changes/2026-10-29-host-map-and-application-source.md), [L0-15 deploy gates](../changes/2026-10-29-deploy-gates.md)
- [ ] Hosts in the database, remaining: load the `identitygin` host map from `Service.ListHosts` at start-up (or a live resolver) so deployments drop the host file, and an RPC in identity-service for `identityclient` consumers. Library side done 2026-10-29 (migration 042, `application_hosts`)  #identity  P2
  change: [application hosts](../changes/2026-10-29-application-hosts.md)
  adr: [ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md)
- [x] Multi-pool hardening, **L0-10, the service-account lifecycle** (done 2026-10-29, migration 043): pool-prefixed client ids, rotation overlap, `RevokeAllForApplication`, the legacy id migration (`PrefixAccounts`, `identity service-accounts prefix`), `identity.ServiceTokens` (`ServiceToken`, `AuthenticateCaller`), `serviceaccount/memory` and `serviceaccount/storetest`  #identity  P1
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  change: [client ids](../changes/2026-10-29-service-account-client-ids.md), [lifecycle](../changes/2026-10-29-service-account-lifecycle.md)
On 2026-10-30 the tenant layer of ADR 0009 advanced through steps (a) to (e) and (g): the `org.Tenant` entity and its read store, the atomic lifecycle (create with its two pools and console, delete with `ErrTenantInUse` and `ErrRootTenantProtected`, suspension as "suspend every pool"), the quotas counted under the tenant row lock with the root tenant exempt, the permission catalog, the platform audit in both pools, and the design's attack rows in memory and on Postgres with the RLS setting on and off. The only structural guard added is `ErrPlatformOnly`: a context scoped to a tenant other than the root one cannot create, delete, suspend or set the ceiling of a tenant. See [the entity](../changes/2026-10-30-tenant-entity.md), [the lifecycle](../changes/2026-10-30-tenant-lifecycle.md), [the quotas](../changes/2026-10-30-tenant-quotas.md), [the permissions](../changes/2026-10-30-tenant-permissions.md), [the audit](../changes/2026-10-30-tenant-audit.md) and [the matrix](../changes/2026-10-30-tenant-matrix.md).

- [x] Pool-level suspension (first step of ADR 0009, done 2026-10-30, migration 045): `SuspendPool`/`ResumePool`, `CanEnter` refuses a suspended pool, `RevokeAllByPool` cuts every credential it holds, matrix row in memory and Postgres. The platform-only wall is in the database (migration 046, a trigger that also guards `allow_shared`). The pool lifecycle is audited through `identity.NewPoolAuditor`, and renaming or deleting a pool is also reserved to the platform role (migration 047)  #identity  P2
  adr: [ADR 0009](../adr/0009-tenants-above-pools.md)
  change: [pool suspension](../changes/2026-10-30-pool-suspension.md)

## Next


Phase B is done in this repo: OAuth sign-in, account linking and email sign-in, on top of the
foundations (accounts, options constructor, session freshness), the key versions, the hooks and
the per-flow limits. What is left is publishing the ecosystem
under a vanity import path (ADR 0005), which starts with a few decisions, and then the release;
the consumers then adopt the new features. Everything since v2.15.0 is unreleased, and so is everything
in `identitygin` since its last tag: its `go.mod` still pins `identity` v2.13.0 while the code uses
newer APIs, so it builds only inside the temporary `libraries/go/go.work` (delete it and its
`go.work.sum` when done) until identity is released. The `mcpkit` impersonation-actor item and the
`identityclient` remote-actor item live in their own backlogs and are not identity work.

- [ ] Decide the publication questions that block the release and accept ADR 0005: the first version of the new path (recommended `/v3` at v3.0.0; the path change already breaks imports, so `New` can ride on it), personal account or organization and its name (recommended `ralvarez-go` if one is created), whether the notifier is a service or a library, and whether the README mentions AI assistance  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Release the work since v2.15.0 under the new path (the 2.15.0 section is backfilled); check the public API with `git diff v2.15.0`, cut it with `task tag`; waits for the decision above and for the migration items. Then release `identitygin` (bump its `require` to the new identity first), and list the changes consumers must act on in the release notes: `Cookies` are `Secure` by default (`Insecure` is the opt-out; finance passes `Secure: cookieSecure`, so a development value of false now needs `Insecure: !cookieSecure`), an email-change request now sends two mails (the notice to the old address first), the length error of `ValidatePasswordPolicy` gains a wrapping prefix, migrations 028, 029 and 030 must be run, the password lockout is keyed by address **and client IP** (`CheckAttempts`/`RecordFailure`/`ResetAttempts` take the IP; `DeviceInfo.IP` must come from a trusted source), `migrate.Status` returns one segment per schema area and `migrate.Up` accepts slices, `WithAfterLogin` now fires for passkey sign-ins, and a new password may not contain the account's email, its local part or its name (`auth.ErrPasswordDenied`, 422). The deprecated forms are **removed**: `NewFromDeps` (use `New`), `RequestEmailChange`/`DeleteAccount`/`DisableTOTP` (use the `Fresh` variants), `jwt.New` (use `NewChecked`), `LegacySecret`/HS256, and the `FinishWebAuthn*` finish methods (use the `For` variants). The new sign-in field `user.must_change_password` (and `auth.UserInfo.MustChangePassword`) is set by the opt-in `WithPasswordRecheck` (migration 030); the stored email is now trimmed and lower-cased at every write (no migration: `citext` keeps the old rows comparable); `LegacyDataReport` counts what still holds an older format; `cmd/identity validate` checks a deployment from outside the service; and the Observer gained its optional second half (`PasswordHashObserver`, the `two_fa_*` outcomes). Mention the opt-in additions too (step-up challenge, suspension sweep/filter/hook, the three configurable settings, the impersonation TTL and target policy, the password-hash report, `WithPasswordRecheck`, the legacy-data report, the backup-code pepper keyring and the trusted devices); they need no action; the per-consumer checklist is in the guide; once the multi-pool hardening ships, add the forced sign-in at deploy, the client-id prefix and the multi-pool mode  #identity  P1
  change: [options constructor](../changes/2026-10-27-options-constructor.md)
  change: [password re-check](../changes/2026-10-28-password-recheck.md)
  change: [CLI validate](../changes/2026-10-28-cli-validate.md)
  guide: [upgrade the consumers](../guides/upgrading-consumers.md)
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Prepare the ecosystem for public: scan the full git history of every repository for secrets, generalize the docs that name private projects (`finance`, `ralvagym`, the notifier), add `SECURITY.md`, `CONTRIBUTING`, a code of conduct and a threat model, state that the code is single-maintainer and unaudited, add the README attribution to Better Auth linking the [comparison review](../reviews/2026-10-26-better-auth-comparison.md), and, if third parties are to consume it, publish an SBOM with signed tags and artifacts (provenance)  #identity  P1
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Migrate the module path to `go.ralvarez.dev/<module>` in dependency order (corekit; email, pgkit, ratelimit, restkit; ginkit, mcpkit, identity; identitygin, identityclient; then the applications), updating `go.work`, Taskfiles and docs, with `GOWORK=off` builds as the check  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)

## Later

Multi-pool hardening, what remains after phase 2 (all P1; phase 3 follows the closed phase 2, see the [plan](../plans/2026-10-29-multi-pool-hardening.md)).

- [x] Close the two open questions of the design before phase 1 starts: the delegated-administration model of S10 and the reading of the `identitygin` reference layout. Answered on 2026-10-29: S10 as proposed with an optional platform-wide **two-person approval for widening** (off by default), and the reference layout as level 0, verified and fail-closed but **optional to mount**. Decided on 2026-10-29: the legacy client-id policy (option C, refused in multi-pool unless allowed, plus a migration command with a transition window) and `identityclient` as its own module  #identity  P1
  design: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md)
- [ ] Multi-pool hardening, **phase 3, what is left** (L0-10 is done above): the caller side and the token endpoint of `identitygin` (`RequireCaller`, the reference layout under level 0, over `ServiceTokens`), the new modules `identityconnect` and `identitygrpc` (interceptors, error mapper, metadata helpers, no message types), `identityclient` checking `client_id`, the conformance suite through a `Driver` (L0-19), and the strict mode as the v3 default. All of it is in other modules except the `Driver` suite and the default  #identity  P1
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  design: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md), [deployment and consumption models](../designs/2026-10-29-deployment-and-consumption-models.md)
- [ ] Adopt the hardening in the services (their own backlogs are not updated): identity-service drops its service-account wrapper, token issuer and `callerauth` for the library and keeps its `identity.v1` servers; `contracts` gets the additive `identity.v1` changes and `oauth.yaml`; `identityclient` checks the token's `client_id`; finance, ralvagym, repuestos and the notifier mount `HostMap`, delete their ad-hoc host-map code, and gain a two-pool end-to-end test; audit who sets `scope.WithPool` and `scope.WithApplication`  #identity  P1
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  design: [tenant resolution at the edge](../designs/2026-10-29-tenant-resolution.md)

Publication hardening.

- [ ] Protect the `ralvarez.dev` domain and deploy the `go.ralvarez.dev` Worker with an allowlist of modules: auto-renewal for years, registrar lock, 2FA, DNSSEC, a second recovery contact; prove it from a clean directory with `GOFLAGS=-mod=mod GOPROXY=direct go get`  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)

Phase A leftovers: events, once a consumer names the need.

- [ ] Extract the shared outbox kit, Relay only (ordered event relay from the notifier's `event_outbox` and the two `auditbus` copies); the job Queue stays in the notifier until a second consumer needs it. Gated on A6 and on a consumer naming the need for events; if none does, move to Someday  #identity  P2
  adr: [ADR 0003](../adr/0003-shared-outbox-kit.md)
- [ ] Append domain events through the Relay in the use case's transaction; needs the Relay, an optional `Deps.Transactor` over `pgkit.Transactor` (the mechanism is released in `pgkit` v0.10.0 and the Postgres stores already join it; [ADR 0006](../adr/0006-transaction-port-for-use-cases.md), accepted 2026-10-28) and a named consumer  #identity  P3
  plan: [adoption plan, A3b](../plans/2026-10-26-better-auth-adoption.md)

Phase B, federated and passwordless sign-in.

- [ ] OAuth leftovers: a non-OIDC provider adapter (GitHub), refreshing and updating stored provider tokens, and a per-provider opt-out of the 2FA step if a consumer needs one  #identity  P3
  change: [OAuth sign-in](../changes/2026-10-27-oauth-sign-in.md)

Phase C, hardening.

- [ ] Adopt the new features in the consumers once released (wire `tenancy.WithAuditor(identity.NewPoolAuditor(...))` and a `NewCredentialRevoker` that includes the auth and PAT stores, so a pool suspension is audited and cuts credentials; finance-platform, ralvagym, repuestos-edge-insiders, identity-service, notifier-service, the two `-bus` modules): `TrustProxies` and `CheckTrustedProxies` at startup, a trustworthy client IP in `DeviceInfo` (it is half of the login lockout key), `Insecure` in place of `Secure`, `RejectImpersonation` on the password, TOTP and passkey routes, `RequestEmailChangeFresh` in place of the removed `RequestEmailChange`, `DeleteAccountFresh`/`DisableTOTPFresh` in place of the removed password-taking forms, `identity.New` in place of `NewFromDeps`, `jwt.NewChecked` in place of `jwt.New`, the `FinishWebAuthn*For` methods in place of the removed ones, `RefreshReuseGrace` (a few seconds) with the client retrying on `ErrTokenRotated`, `WithPasswordPolicy` with `hibp` and `denylist`, `SuspendAccountFor`, and a move from bcrypt to `argon2id` (size `MaxConcurrent` x `MemoryKiB` for each process; do not go back to bcrypt once users hold passwords over 72 bytes). The opt-in additions: `WithStepUp` plus the login body's proof and `LoginWithChallenge`, `ReactivateExpired` on a schedule, `ListUsersFiltered` in the admin screen, `WithAfterSuspend`, `WithImpersonationTTL` and `WithImpersonationPolicy`, `PasswordHashReport` while the hashes migrate, `WithPasswordRecheck` (migration 030) plus the `must_change_password` promise in the sign-in response, and the `BackupCodePeppers` keyring when rotating the pepper  #identity  P2
  change: [Argon2id hasher](../changes/2026-10-27-argon2id-hasher.md)
  change: [impersonation](../changes/2026-10-27-impersonation.md)
  change: [vulnerability scan and leak check](../changes/2026-10-27-vuln-and-leak-gate.md)
- [ ] Consumer follow-ups from the tenant-isolation and email changes (found by reading their code on 2026-10-28, not tested; their backlogs are not updated): the identity-service `importer` matches `email = $2` as a natural key and must pass it lower case; finance `devseed` `ownerIDByEmail` must receive a lower-case address; any caller that acts on a user of another pool by id must put that pool on the context with `scope.WithPool` (the user store now answers `ErrNotFound`); an operator reading audit across pools must call `ListAudit` per pool; ralvagym and its bus `identitymirror` insert addresses as received and keep working through the lower-casing trigger  #identity  P2
  change: [email column as text](../changes/2026-10-28-email-column-text.md), [user store scoped by id](../changes/2026-10-28-user-store-pool-scoped-by-id.md)

v3 structural consolidations (evaluated on 2026-10-28; the cheap ones are done).



- [ ] Retire the legacy data readers once `LegacyDataReport` reaches zero in every pool: plain-text TOTP secrets, `h2:`/bare SHA-256 backup codes and bcrypt verification. Decided 2026-10-28: the readers stay until the data is migrated; the report is the gate (unversioned ceremony signatures live minutes and need no count)  #identity  P3
  change: [legacy data report](../changes/2026-10-28-legacy-data-report.md)

Enterprise readiness (evaluated on 2026-10-28; none of these blocks the current consumers, they are what a larger buyer asks).

- [ ] Decide per-pool or per-organization auth policy: `auth.Config` (password policy, MFA, SSO, WebAuthn RP) is per instance, and `user_pools` only holds `session_scope`, `pat_scope_max` and `allow_shared`. If business tenants need different policies inside one instance, add a per-pool/organization policy or require separate instances. Document the chosen model.  #identity  P3
- [ ] Give the database a role per schema: today one application role holds grants on every identity table, so the codegen boundary is the only wall; a role per slice (its own credentials or `SET LOCAL ROLE` per transaction) with grants only to its schema would make the base refuse a cross-slice read even if a query slipped through. Decide the connection model first (pool per slice vs role per transaction)  #identity  P3
- [ ] Tenant isolation, what the multi-pool hardening does not cover: decide whether a customer ever needs a database per pool, and whether the policies stay opt-in outside multi-pool mode. Whether `auth`'s store filters by the pool is decided (yes, phase 2 of the hardening)  #identity  P3
  design: [tenant isolation threat model](../designs/2026-10-28-tenant-isolation-threat-model.md), [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md)
  plan: [tenant isolation rollout](../plans/2026-10-28-tenant-isolation-rollout.md)
- [ ] Row-level security, what is left: measure a database larger than memory and the writes to the RBAC tables, and run `PruneTokens`/`PruneAudit` under the platform role. Every policy is one equality since migrations 038-039 (no subquery is left), the platform role is documented and its pool administration and the bypass are tested, and the prefix search, a single-row write and 16 concurrent clients are measured; on this host the clock does not separate the equality from the old parent probe, only the plan does  #identity  P3
  change: [row-level security](../changes/2026-10-28-row-level-security.md), [email column as text](../changes/2026-10-28-email-column-text.md), [platform role and cost](../changes/2026-10-29-rls-platform-role-and-cost.md), [every tenant row carries its pool](../changes/2026-10-29-every-tenant-row-carries-its-pool.md)
  guide: [operating with row-level security](../guides/row-level-security.md)
- [ ] Decide the durability of asynchronous work: `asyncQueue` is in memory, so a crash loses queued mail and password re-checks (a token can be requested again; a re-check retries on the next login). When a consumer needs retries, move the jobs to the outbox/Relay (ADR 0003/0006) or a queue, and consider splitting the worker into its own process; the API keeps the fast path  #identity  P3

Phase D, developer experience and structure.

- [ ] `ralvaskills` leftovers from the 1.12.0 publish: the registry tarball strips the executable bit of every skill `assets/*.sh` (installed copies are 644, so they run through `bash` or a task target); teach `cmd/generate-registry` to keep the modes, and run `rsk update --global` when the global copies should leave `go-architect` 1.10.0 and `repo-tooling-architect` 1.4.0  #global  P3
- [ ] CI for the repositories still without the workflow: `identityotel` once identity v3 is published (it pins v2.13.0 and uses the unreleased observer), and the `libraries/web` repos once their package manager is confirmed; `identitygin` and `identityclient` keep their `workflow_dispatch` + `act` design. The 25 existing workflows are SHA-pinned with a standard `.actrc` (2026-10-28), so a new one copies that shape  #global  P3

- [ ] `cmd/identity` remaining command: `ensure-admin`, which needs the shared bootstrap / wiring decision. `migrate up|status|down`, `keys generate` and `validate` (DSN, pending migrations and the key material, with `--keys-only`) are done with cobra; `termkit` is not used  #identity  P3
  plan: [adoption plan, D2](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Design the module contract and transport-neutral endpoint definitions, after hooks and the options constructor have landed  #identity  P3
  idea: [identity as a framework](../ideas/2026-10-26-identity-as-a-framework.md)
- [ ] Decide where cross-kit docs and the extraction ledger live (the platform queue in `identity-service`, or elsewhere) and move the kit strategy there  #identity  P3
  idea: [kit strategy](../ideas/2026-10-26-kit-strategy.md)

Performance.

- [ ] Benchmark `identitygin` against a plain `net/http` handler set over the same use cases: (1) handler-level with `httptest` and stubbed ports to isolate framework overhead (`b.ReportAllocs`), (2) end to end with real Postgres, Valkey and argon2/bcrypt on `POST /login` and token refresh; write the numbers up as a review, add the Argon2id capacity model (`MaxConcurrent` x `MemoryKiB` per process) and a p95 target for login and refresh, and use them to decide whether an `identityhttp` adapter is worth building  #identity  P3

Phase E, when a consumer asks (listed here while it is wanted but unscheduled).

- [ ] Extend PATs with scopes mapped to permission codes (and optional per-token rate limit)  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Session device metadata and last-active display; record the last login method  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Tenant layer ([ADR 0009](../adr/0009-tenants-above-pools.md), accepted 2026-10-30). **Done:** the rename `tenancy` to `org` ([change](../changes/2026-10-30-rename-tenancy-to-org.md)); the schema, migration 048, with the seeded `DefaultTenantID` and `RootTenantID`, the backfill and the tenant-aware `user_pools` guard ([change](../changes/2026-10-30-tenants-schema.md)); `scope.WithTenant` and `app.tenant_id` with the `tenants` and `user_pools` policies and `validate` support ([change](../changes/2026-10-30-tenant-scope-and-rls.md)); `org.Pool.TenantID` and `Service.ScopePool` ([change](../changes/2026-10-30-pool-tenant-and-scope.md)); the `org.Tenant` entity and its read store ([change](../changes/2026-10-30-tenant-entity.md)); the tenant lifecycle, `CreateTenant` in one transaction, `DeleteTenant` with `ErrTenantInUse` and `ErrRootTenantProtected`, and tenant suspension as "suspend every pool" ([change](../changes/2026-10-30-tenant-lifecycle.md)); the quotas, counted under the tenant row lock with the root tenant exempt and the ceilings set only through `SetTenantQuotas` ([change](../changes/2026-10-30-tenant-quotas.md)); the `system:*` and tenant permission catalog ([change](../changes/2026-10-30-tenant-permissions.md)); the platform audit of tenant actions in the root tenant's pool and the target tenant's admin pool ([change](../changes/2026-10-30-tenant-audit.md)); the design's tenant attack rows, in memory and on Postgres with the RLS setting on and off, with the platform-only guard ([change](../changes/2026-10-30-tenant-matrix.md)). **Remaining, in this order:** (c-bis) the optional stored counters (`pool_count`/`application_count`) need a numbered migration and a backfill, and wait for the owner; (f) `EnsureRoot` and `ensure-admin` (needs the owner's decision on the shared bootstrap); (h) identity-service, in its own repo  #identity  P2
  adr: [ADR 0009](../adr/0009-tenants-above-pools.md)
  design: [tenants above pools](../designs/2026-10-29-tenants-above-pools.md)
  idea: [organization memberships (shelved)](../ideas/2026-10-29-org-memberships.md)
- [x] The ceilings of a tenant are the platform's (ADR 0009, decision 13; done 2026-10-30, migration 049): a guard on `tenants` refuses `max_pools`, `max_applications`, `code`, the deletion, the two pool columns and the id from a role that is neither a superuser nor `BYPASSRLS`; `SetTenantQuotas` and the tenant delete answer `ErrPlatformRoleRequired` when it refuses, and renaming the tenant stays allowed (`tenant:update`). Still open in the family: `is_root` and the stored counters (c-bis)  #identity  P2
  adr: [ADR 0009](../adr/0009-tenants-above-pools.md)
  change: [tenant ceiling guard](../changes/2026-10-30-tenant-ceiling-guard.md)
- [x] The quota holds for every writer (ADR 0009, decision 9; done 2026-10-30, migration 050): two `BEFORE INSERT` triggers on `user_pools` and `applications` lock the tenant, count and refuse past the ceiling with SQLSTATE `IDQ01`, mapped to `ErrTenantQuotaExceeded`; the root tenant is exempt. The service's check stays as the fast path  #identity  P2
  adr: [ADR 0009](../adr/0009-tenants-above-pools.md)
  change: [tenant quota guard](../changes/2026-10-30-tenant-quota-guard.md)
- [x] A tenant renames itself (done 2026-10-30): `org.TenantRenamer` and `Service.RenameTenant` with `requireTenantAccess` (platform, root tenant or the tenant itself; `ErrTenantMismatch` otherwise), `tenant:update` audited in the tenant's admin pool and, for a platform rename, in both. Additive, no migration  #identity  P3
  change: [tenant rename](../changes/2026-10-30-tenant-rename.md)
- [x] The platform credential is checked too (done 2026-10-30): `validate --multi-pool --platform-dsn` gains `platform-role` (it must bypass), `platform-separation` (not the application role, not a role it inherits) and `platform-privilege` (reads the administration tables and prunes the trail). Without the flag the three lines are skipped. See [the privilege model](../guides/privilege-model.md)  #identity  P2
  change: [platform pair checks](../changes/2026-10-30-platform-pair-checks.md)
## Someday

- [ ] OIDC provider through `fosite` or `zitadel/oidc` (P4 of the app-scoped RBAC design); before starting, re-check the Better Auth SSO, OIDC provider and MCP plugins, which the [2026-10-29 update](../reviews/2026-10-26-better-auth-comparison.md) did not cover  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] OAuth 2.1 provider for MCP clients (client ID metadata document registration), token exchange and agent delegation with an `act` claim; builds on the OIDC provider item  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] One-time-token session handoff between applications under one login; captcha hook; translated mail; audit-event export to a SIEM; disposable-email check  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] SAML SSO and SCIM provisioning  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Device-authorization flow, username sign-in, several signed-in accounts in one browser  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Decide whether to move password and TOTP into `accounts` (option A of ADR 0002)  #identity  P3
  adr: [ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md)
- [ ] Measure the consumer-side cost of `goose` dependencies and decide whether `migrate` becomes its own module  #identity  P3
  review: [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md)
