# identity backlog

Sequencing and blockers: [Better Auth adoption plan](../plans/2026-10-26-better-auth-adoption.md).
Origin of the first batch: [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md).
Phase letters (A to E) refer to the plan.

## Doing

D1, A2, A4, A5, C8 (keys), C4, A3a, C3, B1, B2, B3 and most of C closed on 2026-10-27 and 2026-10-28: password policy, Argon2id, suspension details, impersonation, email-change hardening, the refresh grace window, the `govulncheck` and `goleak` gate, usernameless passkey sign-in, and the `identitygin` routes and hardening (see [done/2026-10.md](done/2026-10.md)). On 2026-10-28 the module migration contract (ADR 0001), the `identitygin` passkey management routes and the passkey login hooks, the lockout key split by address and client IP, the step-up challenge that caps guessing per address, the suspension sweep, filter and hook, the configurability leftovers, the impersonation token lifetime and target policy, the password-hash report, the backup-code pepper rotation, the password identity check (with the live HIBP run), the background breach re-check of a stored password (migration 030, the sign-in flag), the single stored form of an email address (now owned by the `email` kit and applied at every entry point), the legacy-data report, the transaction-port ADR and the sqlc configs scoped to four slices, the removal of the APIs deprecated for v3 (with the sqlc/archtest cleanup and the dead helpers), the Observer port and its second half (the 2FA outcomes and the hasher timing), the `identityotel` module, the trusted devices (stores, service, routes, storetest and the end-to-end TOTP skip) and the consumer upgrade guide also closed. The rsk tooling bootstrap covered every repo in `libraries/go` and `libraries/web`, and the CLI (migrate, keys and validate) and the GitHub Actions CI landed, with every action pinned by SHA and a standard `.actrc` for the local runs. The `go-architect` skill gained the no-anonymous-interfaces check, was published as 1.12.0, and the 26 go repos moved their `.rsk` pins to it. A closing reading pass removed the duplicated account load, address fold, password-rule helper, CLI connector, span tail and capability interfaces the session had left (no behavior change). Tenant isolation followed on 2026-10-28: the user store scoped by id, the pool required on request, the per-pool lockout and audit trail, the append-only audit grant, ADR 0006 accepted with `pgkit` v0.10.0 and v0.11.0 published, and opt-in row-level security with its measurement (see [done/2026-10.md](done/2026-10.md)). Nothing from identity in those days is pushed or released.

On 2026-10-29 the tenant-isolation second part closed: the platform role of the policies is proved and documented, every tenant table carries `pool_id` (migrations 034-039) with a composite foreign key to its parent, every policy is one equality, and the `pat`, `serviceaccount` and `tenancy` stores filter by the pool on the context with `WithRequiredPool()`. That also closed two writes the schema used to allow (a role granted to a user of another pool, a role paired with another application's permission) and removed the last foreign-key gap on `user_roles`. The prefix search, a single-row write and 16 concurrent clients were measured. Tenant resolution then closed with [ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md) (the deployment declares host → application, the application row is the only source for its code and pool, the pool is never a token claim) and `identitygin.HostApplication`/`HostMap`/`Middleware`; three designs record the reasoning ([secret lookups](../designs/2026-10-29-secret-lookups-and-the-pool.md), [tenant resolution](../designs/2026-10-29-tenant-resolution.md) and [deployment and consumption models](../designs/2026-10-29-deployment-and-consumption-models.md)). Reading the code for that question turned up that the **application**, not the pool, is the remaining weak point: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md) is the plan for it. See [done/2026-10.md](done/2026-10.md).

On 2026-10-29 the [multi-pool hardening design](../designs/2026-10-29-multi-pool-hardening.md) fixed 19 decisions (credentials bound to the application with a pool-level session scope and a narrowing-only per-application flag, the pool id as the prefix of the service-account client id, delegated administration with ceilings that only narrow, the library never importing the owner's `identity.v1`, a forced sign-in at deploy accepted) and the [execution plan](../plans/2026-10-29-multi-pool-hardening.md) orders its 22 level-0 pieces in four phases. All of it is P1; phases 0, 1 and 2 are below, L0-10 and the pool suspension followed on 2026-10-30, and the rest of phase 3 waits in `Later`. Phase 1 closed its residuals on 2026-10-29: the concrete `CredentialRevoker`, the end-to-end ceremony rows, the one-transaction approval apply and migration 041 (`ott_kind` for magic link and email code). The new Postgres tests reuse the package fixtures (`insertTestPool`, `newAppInPool`, `insertApp`) and keep their repeated SQL in constants, and the go-architect pass typed `ApprovalVote.Decision` as `tenancy.ApprovalDecision` and replaced the matrix's test-only auth aggregation with the existing `auth` ports.

- [ ] Hosts in the database, remaining: load the `identitygin` host map from `Service.ListHosts` at start-up (or a live resolver) so deployments drop the host file, and an RPC in identity-service for `identityclient` consumers. Library side done 2026-10-29 (migration 042, `application_hosts`)  #identity  P2
  change: [application hosts](../changes/2026-10-29-application-hosts.md)
  adr: [ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md)
On 2026-10-30 the tenant layer of ADR 0009 advanced through steps (a) to (e) and (g): the `org.Tenant` entity and its read store, the atomic lifecycle (create with its two pools and console, delete with `ErrTenantInUse` and `ErrRootTenantProtected`, suspension as "suspend every pool"), the quotas counted under the tenant row lock with the root tenant exempt, the permission catalog, the platform audit in both pools, and the design's attack rows in memory and on Postgres with the RLS setting on and off. The only structural guard added is `ErrPlatformOnly`: a context scoped to a tenant other than the root one cannot create, delete, suspend or set the ceiling of a tenant. See [the entity](../changes/2026-10-30-tenant-entity.md), [the lifecycle](../changes/2026-10-30-tenant-lifecycle.md), [the quotas](../changes/2026-10-30-tenant-quotas.md), [the permissions](../changes/2026-10-30-tenant-permissions.md), [the audit](../changes/2026-10-30-tenant-audit.md) and [the matrix](../changes/2026-10-30-tenant-matrix.md).

The same day the layer closed in this repository: the guards of migrations 049-053 (the platform columns of a tenant, the quotas as an insert backstop on every writer, the root flag and the append-only audit trail, a deletion that is final, an application that moves only inside its tenant, and the pool and application codes with the shape the Go side enforces), `EnsureRoot`/`EnsureRootAdmin` ([change](../changes/2026-10-30-ensure-root.md)), the root tenant no longer suspendable ([change](../changes/2026-10-30-root-tenant-not-suspendable.md)), the tenant rows of the matrix under the real policies ([change](../changes/2026-10-30-tenant-matrix-real-policies.md)), the go-architect style guards in the gate ([change](../changes/2026-10-30-style-guards.md)) and two read-only audits, `identity audit code-shape|tenant-quota`, that stand between the code and a constraint on real data ([code shape](../changes/2026-10-30-code-shape-audit.md), [tenant quota](../changes/2026-10-30-tenant-quota-audit.md), [CLI](../changes/2026-10-30-cli-audit.md)). [ADR 0010](../adr/0010-tenant-layer-implementation-decisions.md) records the decisions 0009 left open: the root's derived codes and adoption rule, the 1-55 character tenant code, the bootstrap as a deployment call (no `identity ensure-admin` command, [change](../changes/2026-10-30-bootstrap-in-the-consumer.md)), the unsuspendable root tenant, the rejected stored counters and the audit-before-`CHECK` rule.

The audits then ran against every deployment on 2026-10-30: `code-shape` came back empty on the four databases that have the pools model, which unlocked **migration 053** ([change](../changes/2026-10-30-code-shape-guards.md)), and `tenant-quota` could not run anywhere because no deployment carries 048 yet — every one of them is at identity schema version 26 — so the `DefaultTenant` ceiling question closed as not applicable (048 seeds `max_pools = 100` against 6/2/1/1 live pools). What remains is not library work: identity-service adopting `EnsureRootAdmin` and the migrations, and the publication decisions.

On 2026-11-01 two modules came out of this repository's design ([outbox and notifier as libraries](../designs/2026-10-31-outbox-and-notifier-libraries.md)). `go.ralvarez.dev/outbox` is released as v0.1.0 to v0.3.0 (private `ralvarez-go/outbox`): the Relay (ordered, at-least-once event publishing with backoff, parking and pruning), the job Queue (leases with a token handshake, `Worker`, `PollDispatcher`), `Backoff`/`Permanent`, Postgres and in-memory adapters and conformance suites; the notifier's event relay already runs on it (`notifier-service` `d068628`). The Queue was extracted against the recommendation of the [River comparison](../designs/2026-11-01-river-vs-own-queue.md) (owner's choice). `go.ralvarez.dev/notifier` is released as v0.1.0 (private `ralvarez-go/notifier`): the whole delivery domain of `notifier-service` plus `notifiertest`, with the console and sender code in the library, not the service as the design said, because they share one store type with the worker. Not done: the vanity entry for `notifier` is committed in `go-vanity` (`d35cfcc`) but not deployed, so `notifier-service` still builds against the library through a local `replace` on the uncommitted branch `feat/use-notifier-library`. See [done/2026-11.md](done/2026-11.md).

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

- [ ] Decide the publication questions that remain for ADR 0005. The path `go.ralvarez.dev/<module>` and the major version are applied: identity v3.0.0 and v3.0.1 are published under it, and every library is migrated. The organizations exist (`ralvarez-go`, `ralvarez-apps`, `ralvarez-apis`, `ralvarez-infra`, `ralvarez-ai`, `ralvarez-studio`). `notifier` is both, decided 2026-10-31 (the service stays; the library `go.ralvarez.dev/notifier` exists since 2026-11-01). Still open: whether the README mentions AI assistance, (visibility is deferred: every repository stays private for now)  #identity  P3
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Migrate the consumers to `go.ralvarez.dev`. Done: `notifier-service` (`f3fb78d`), `finance-platform` (`3cf6ae8`), `repuestos-edge-insiders` (`4ac88a7`). Blocked by one decision, the session freshness of the removed methods: `ralvagym`, `finance-platform-bus` (`feat/bus-consumers`) and `ralvagym-bus` (`feat/bus-audit`) call `DisableTOTP`, which is now `DisableTOTPFresh`. Their work is in a stash in each repository. `identity-service` stays on `identity/v2` v2.15.0 until the same decision is made  #identity  P1
  change: [module path v3](../changes/2026-10-31-module-path-v3.md)
- [x] Session age: each of `DisableTOTPFresh`, `RequestEmailChangeFresh` and `DeleteAccountFresh` has its own configurable window (`Config.FreshAge*`), defaulting to 15 minutes, which is the owner's number to set (done 2026-11-01, [change](../changes/2026-11-01-fresh-windows.md)). The consumers still need to call the methods with validated claims  #identity  P1

## Later

- [ ] (Parked: identity stays private for now) Finish the public-readiness work for identity. Drafted and pushed (`e06f926`): `SECURITY.md` and `CONTRIBUTING.md`, the Better Auth acknowledgement in the README. Still open: the reporting contact in `SECURITY.md` (a placeholder until you choose it); a generic threat model (the one in `docs/designs/` covers tenant isolation only); generalize the docs that name private projects (`finance`, `ralvagym`, the notifier); the full history scan found 6 generic-API-key matches, all in `_test.go` fixtures (`auth/backup_rotation_test.go`, `auth/jwt/keyed_test.go`, `pat/token_test.go`), to be confirmed against real deployments; an SBOM and signed tags if third parties will consume it  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)

Multi-pool hardening, what remains after phase 2 (all P1; phase 3 follows the closed phase 2, see the [plan](../plans/2026-10-29-multi-pool-hardening.md)).

- [ ] Multi-pool hardening, **phase 3, what is left** (L0-10 is done above): the caller side and the token endpoint of `identitygin` (`RequireCaller`, the reference layout under level 0, over `ServiceTokens`), the new modules `identityconnect` and `identitygrpc` (interceptors, error mapper, metadata helpers, no message types), `identityclient` checking `client_id`, the conformance suite through a `Driver` (L0-19), and the strict mode as the v3 default. All of it is in other modules except the `Driver` suite and the default  #identity  P1
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  design: [multi-pool hardening](../designs/2026-10-29-multi-pool-hardening.md), [deployment and consumption models](../designs/2026-10-29-deployment-and-consumption-models.md)
- [ ] Adopt the hardening in the services (their own backlogs are not updated): identity-service drops its service-account wrapper, token issuer and `callerauth` for the library and keeps its `identity.v1` servers; `contracts` gets the additive `identity.v1` changes and `oauth.yaml`; `identityclient` checks the token's `client_id`; finance, ralvagym, repuestos and the notifier mount `HostMap`, delete their ad-hoc host-map code, and gain a two-pool end-to-end test; audit who sets `scope.WithPool` and `scope.WithApplication`  #identity  P1
  plan: [multi-pool hardening](../plans/2026-10-29-multi-pool-hardening.md)
  design: [tenant resolution at the edge](../designs/2026-10-29-tenant-resolution.md)

Publication hardening.

- [x] Parked (2026-11-01): the `notifier` library is not published as a consumer target and its repo is archived; `notifier-service` keeps its domain. The switch branch `feat/use-notifier-library` was deleted without a backup (uncommitted, never pushed)  #notifier  P1 — parked 2026-11-01
  change: [outbox and notifier as libraries](../designs/2026-10-31-outbox-and-notifier-libraries.md)
- [ ] Move the notifier's `Worker` and dispatchers onto the kit's `Queue`, `Worker` and `PollDispatcher`. The contract is proven (2026-11-01): the notifier's own tables pass `storetest.RunQueue` through a test adapter, 20 cases over memory and Postgres, after the suite learned to describe consumer-owned tables (`outbox` commit `8ba8b1f`, unreleased). What is left is the rewrite itself: the rate-limit reservation that is held until the outcome is recorded, `natsjs`'s lease-token dispatcher and about 400 lines of tests change, for no behaviour gain. Do it only if a second consumer of the Queue appears  #notifier  P3
  design: [River or our own Queue](../designs/2026-11-01-river-vs-own-queue.md)
- [ ] Accept [ADR 0011](../adr/0011-outbox-as-built.md) (proposed 2026-11-01), which accepts ADR 0003 as refined by what the `outbox` module shipped; on acceptance flip the status line of 0003 only  #identity  P2
  adr: [ADR 0011](../adr/0011-outbox-as-built.md)
- [x] Move the two `auditbus` copies onto `outbox` (2026-11-01): done. The relay is the kit's Relay over the existing `audit_outbox` table through a store and a sink adapter; no data migration. Merged into the buses' default branches as port commits (finance `d4222c9f`, ralvagym `7877a8b`); the old `feat/bus-*` branches and worktrees are removed. The goose bump (3.28 to 3.29) was checked against the finance bus's migration tests  #identity  P2 — done 2026-11-01
  adr: [ADR 0003](../adr/0003-shared-outbox-kit.md)
- [ ] Durable mail for identity through `outbox.Queue`, only if a deployment embeds identity without the notifier and cannot lose mail on a crash (identity-service already gets it from `notifierclient`). Designed 2026-11-01: a job holds the flow, the address and the scope, never a token; the deployment runs the worker. Gated on that question and on a failed-job view in the kit  #identity  P3
  design: [identity durable mail through outbox](../designs/2026-11-01-identity-durable-mail-through-outbox.md)
- [ ] Follow-ups of the two new modules, none blocking: `outbox`: a generic `natsjs` sink (the notifier's is tied to its subjects and protobuf), a Prometheus hook for `RelayPass`, a configurable table name if a second consumer wants one, an `outboxtest` package if `memory` stops being enough. `notifier`: split the console, sender book and domain checks into sub-packages (design 4.2 item 4), enable `betteralign` (22 structs in the moved code would be reordered, one with a positional literal), run the doc-comment check, and decide whether `Enqueue` joins the ambient transaction (`Deps.Transactor`, design 4.2 item 1; not built)  #notifier  P3
  design: [outbox and notifier as libraries](../designs/2026-10-31-outbox-and-notifier-libraries.md)
- [ ] Unpushed commits waiting for the owner's OK: `identity` (13 commits on `main` and the uncommitted `docs/README.md`, which holds the owner's design row plus this session's index rows), `outbox` (one docs commit), `go-vanity` (`d35cfcc`, the `notifier` entry, not deployed; push only with the deploy)  #identity  P2
- [x] `feat/outbox-queue` of `notifier-service` merged into its `main` (`be3733a`, the queue-suite test over the notifier's tables; pinned to `outbox` v0.4.0), pushed, worktree and branch removed (2026-11-01)  #notifier  P2 — done 2026-11-01
- [x] The parked `notifier` repository is archived (owner, 2026-11-01). `go.ralvarez.dev/notifier` keeps serving through `go-vanity`; nothing consumes `v0.1.0`  #notifier  P3 — done 2026-11-01
- [x] Bus features on the default branches (2026-11-01): ported as one commit each onto the new layouts, tested and merged. Ralvagym `main` `7877a8b` (the audit bus; its bootstrap tests need a live identity service, which was not available here). Finance `master` `1a27f058` and `d4222c9f` (the audit bus, the push-gone events reader and the metrics listener; the identity-mode switch, the Postgres throttle and `internal/noop` are not carried, because master retired them; invitation push kept on master's version; the audit migration renumbered to `040`). Both are off by default and not deployed. Remaining: deploy and turn on the bus per environment  #identity  P2 — done 2026-11-01
- [ ] Deploy the bus features where they are wanted: finance migration `040` (`audit_outbox`), the `FINANCE_NATS_*`, `FINANCE_AUDIT_SINK`, `FINANCE_EVENTS` and `FINANCE_METRICS_ADDR` settings; ralvagym's `GYM_NATS_*`, `GYM_AUDIT_SINK` and `GYM_METRICS_*` settings. Both need a NATS user per app. Owner's call per environment  #identity  P2
- [ ] Protect the `ralvarez.dev` domain: auto-renewal for years, registrar lock, 2FA, DNSSEC, a second recovery contact. The Worker is deployed (`go-vanity`, 25 modules, per-module owners); these protections are not verified from the repository  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)

Phase A leftovers: events, once a consumer names the need.

- [ ] Append domain events through `outbox` in the use case's transaction (user registered, login failed, account deleted): add an optional `Deps.Transactor` over `pgkit.Transactor` (ADR 0006, accepted), an `outbox.Writer` and a `Sink` that publishes through `natskit`. The Relay and the Postgres writer exist (outbox v0.3.0); what is missing is the identity side and a named consumer for the events  #identity  P2
  plan: [adoption plan, A3b](../plans/2026-10-26-better-auth-adoption.md)
  design: [identity events through outbox](../designs/2026-11-01-identity-events-through-outbox.md), [outbox and notifier as libraries](../designs/2026-10-31-outbox-and-notifier-libraries.md)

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
- [ ] Decide the durability of asynchronous work: `asyncQueue` is in memory, so a crash loses queued mail and password re-checks (a token can be requested again; a re-check retries on the next login). When a consumer needs retries, move the jobs to `outbox` (the Queue and the Relay exist since 2026-11-01; mail can go to the notifier library) and consider splitting the worker into its own process; the API keeps the fast path  #identity  P3

Phase D, developer experience and structure.

- [ ] `ralvaskills` leftovers from the 1.12.0 publish: the registry tarball strips the executable bit of every skill `assets/*.sh` (installed copies are 644, so they run through `bash` or a task target); teach `cmd/generate-registry` to keep the modes, and run `rsk update --global` when the global copies should leave `go-architect` 1.10.0 and `repo-tooling-architect` 1.4.0  #global  P3
- [ ] CI for the repositories still without the workflow: `identityotel` once identity v3 is published (it pins v2.13.0 and uses the unreleased observer), and the `libraries/web` repos once their package manager is confirmed; `identitygin` and `identityclient` keep their `workflow_dispatch` + `act` design. The 25 existing workflows are SHA-pinned with a standard `.actrc` (2026-10-28), so a new one copies that shape  #global  P3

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
- [ ] identity-service: replace its `EnsureSystem` with `identity.Service.EnsureRootAdmin` at start-up ([change](../changes/2026-10-30-ensure-root.md)); the library side is done and its own backlog is not updated. Not library work  #identity  P2

- [ ] **Publish the consumer seam the apps keep copying** (reuse audit 2026-11-01). Three
  interfaces that belong here: `Port`, the narrow surface finance (`internal/identityport`, 142),
  repuestos (132) and ralvagym (`identityapi`, 225) each declare — their own docs say the method
  names are the library's; a read-only `Mirror` (finance 681, ralvagym 794, Jaccard 0.76) that
  copies identity rows into an app database; and an HTTP/Connect fake in `identitytest/fakehttp`
  (ralvagym `internal/identityfake`, 319: an OAuth2 token endpoint, the JWKS and the Connect
  procedures, signing real EdDSA tokens). Each has two or three consumers, so the second-consumer
  rule is satisfied. Where `Port` lives is `identityclient`'s decision (its backlog has the
  counter-row); do not declare two. Origin: [reuse audit](../reviews/2026-11-01-reuse-audit.md)
  #identity  P2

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
