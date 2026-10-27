# identity backlog

Sequencing and blockers: [Better Auth adoption plan](../plans/2026-10-26-better-auth-adoption.md).
Origin of the first batch: [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md).
Phase letters (A to E) refer to the plan.

## Doing

D1, A2, A4, A5, C8 (keys), C4, A3a, C3, B1, B2 and B3 closed on 2026-10-27 (see [done/2026-10.md](done/2026-10.md)).

## Next

Phase B is done in this repo: OAuth sign-in, account linking and email sign-in, on top of the
foundations (accounts, options constructor, session freshness), the key versions, the hooks and
the per-flow limits. What is left is publishing the ecosystem
under a vanity import path (ADR 0005), which starts with a few decisions, and then the release;
the `identitygin` routes follow. Everything since v2.15.0 is unreleased.

- [ ] Decide the publication questions that block the release and accept ADR 0005: the first version of the new path (recommended `/v3` at v3.0.0; the path change already breaks imports, so `New` can ride on it), personal account or organization and its name (recommended `ralvarez-go` if one is created), whether the notifier is a service or a library, and whether the README mentions AI assistance  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Release the work since v2.15.0 under the new path (the CHANGELOG has no 2.15.0 section: fold what that tag shipped out of Unreleased first); check the public API with `git diff v2.15.0`, cut it with `task tag`; waits for the decision above and for the migration items  #identity  P1
  change: [options constructor](../changes/2026-10-27-options-constructor.md)
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Protect the `ralvarez.dev` domain and deploy the `go.ralvarez.dev` Worker with an allowlist of modules: auto-renewal for years, registrar lock, 2FA, DNSSEC, a second recovery contact; prove it from a clean directory with `GOFLAGS=-mod=mod GOPROXY=direct go get`  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)
- [ ] Prepare the ecosystem for public: scan the full git history of every repository for secrets, generalize the docs that name private projects (`finance`, `ralvagym`, the notifier), add `SECURITY.md`, `CONTRIBUTING`, a code of conduct and a threat model, state that the code is single-maintainer and unaudited, and add the README attribution to Better Auth linking the [comparison review](../reviews/2026-10-26-better-auth-comparison.md)  #identity  P1
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Migrate the module path to `go.ralvarez.dev/<module>` in dependency order (corekit; email, pgkit, ratelimit, restkit; ginkit, mcpkit, identity; identitygin, identityclient; then the applications), updating `go.work`, Taskfiles and docs, with `GOWORK=off` builds as the check  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)

## Later

Phase A leftovers: events, once a consumer names the need.

- [ ] Write the transaction-port ADR: a unit of work the root use cases and the Relay can use without importing pgx (`pgkit.RunInTx` exists but serves single stores only); blocks domain events  #identity  P2
  plan: [adoption plan, A6](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Extract the shared outbox kit, Relay only (ordered event relay from the notifier's `event_outbox` and the two `auditbus` copies); the job Queue stays in the notifier until a second consumer needs it. Gated on A6 and on a consumer naming the need for events; if none does, move to Someday  #identity  P2
  adr: [ADR 0003](../adr/0003-shared-outbox-kit.md)
- [ ] Append domain events through the Relay in the use case's transaction; needs the Relay, the transaction port and a named consumer  #identity  P3
  plan: [adoption plan, A3b](../plans/2026-10-26-better-auth-adoption.md)

Phase B, federated and passwordless sign-in.

- [ ] identitygin: the email sign-in routes (request and finish for the link and for the code) and the answers for `ErrRateLimited`, `ErrLockedOut`, `ErrTokenInvalid`, `ErrTokenUsed`, `ErrTokenExpired` and `ErrUserInactive`  #identitygin  P1
  change: [email sign-in](../changes/2026-10-27-email-sign-in.md)
- [ ] identitygin: the account routes (list, begin a link, unlink) and the mappings of `ErrLastSignInMethod`, `ErrAccountAlreadyLinked` (409), `ErrAccountNotFound` (404) and `ErrStaleSession`; passkey deletion can now return `ErrLastSignInMethod` too  #identitygin  P1
  change: [account linking](../changes/2026-10-27-account-linking.md)
- [ ] identitygin: the OAuth routes (begin and callback), the binding cookie (`__Host-`, `SameSite=Lax`, `HttpOnly`, `Secure`, short-lived) and the mapping of `auth.ErrOAuth...` to responses  #identitygin  P1
  change: [OAuth sign-in](../changes/2026-10-27-oauth-sign-in.md)
- [ ] OAuth leftovers: a non-OIDC provider adapter (GitHub), refreshing and updating stored provider tokens, and a per-provider opt-out of the 2FA step if a consumer needs one  #identity  P3
  change: [OAuth sign-in](../changes/2026-10-27-oauth-sign-in.md)

Phase C, hardening.

- [ ] identitygin: map `identity.ErrRateLimited` to 429 and send `Retry-After` from `RateLimitedError.RetryAfter` in `ErrorProblem`/`AbortError`  #identitygin  P1
  change: [per-flow limits](../changes/2026-10-27-flow-limits.md)
- [ ] Rework the login lockout key: `loginKey(email)` lets anyone who knows an address lock its owner out; consider email plus client IP, or a step-up (CAPTCHA) before the lockout, once trusted-proxy IP is dependable  #identity  P3
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)
- [ ] identitygin: make `Secure` the default for the cookies (plain HTTP an explicit opt-out), and decide "HTTPS" from the connection, not from a client-sent `X-Forwarded-Proto`  #identitygin  P2
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)
- [ ] identitygin: fail at startup, or warn loudly, when the gin engine has no trusted proxies configured, since `ClientIP` then trusts any `X-Forwarded-For`  #identitygin  P2
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)
- [ ] identitygin: give the refresh cookie the `__Secure-` prefix (it cannot take `__Host-`, its path is not `/`), and flag a `Domain` set without the `__Host-` prefix in `Cookies.Validate`  #identitygin  P3
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)
- [ ] identitygin: drop the default port from allowed origins in `normalizeOrigin` so `https://app.example.com:443` matches what browsers send; document that only origins you control belong in the list  #identitygin  P3
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)
- [ ] identitygin: a route-group helper or README example that mounts `RequireSameOrigin` on the cookie-authenticated routes without `RequireAuth` (refresh, logout)  #identitygin  P3
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)

- [ ] `PasswordPolicy` port with a breach-list check (Have I Been Pwned range API) and a denylist  #identity  P2
  plan: [adoption plan, C1](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Argon2id `PasswordHasher` adapter with rehash-on-login via `NeedsRehash`, removing the 72-byte password cap  #identity  P2
  plan: [adoption plan, C2](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Admin ban with reason and expiry, and impersonation with an audit actor and an `act` claim  #identity  P2
  plan: [adoption plan, C5](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Add trusted-device 2FA (none exists, a grep finds nothing; read the 2FA flow first) ("remember this device" for a bounded time)  #identity  P3
  plan: [adoption plan, C6](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Usernameless passkey sign-in: the ceremony finish already accepts discoverable credentials, `BeginWebAuthnLogin` still takes an email; add the begin step and the route  #identity  P2
  plan: [adoption plan, C7](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Require a fresh session (`RequireFresh`) to request an email change, and notify the old address; a stolen session can otherwise move the account to the attacker's mailbox; check password change too  #identity  P2
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)
- [ ] Rotation for `BackupCodePepper`: it is one key today, so changing it invalidates every peppered backup code; add a versioned keyring the way `SecretBox` and `CeremonySigningKey` have one (C8c, deferred until a consumer needs it)  #identity  P3
  plan: [adoption plan, C8](../plans/2026-10-26-better-auth-adoption.md)
  change: [key versions](../changes/2026-10-27-key-versions.md)
- [ ] Make three more values configurable, from the configurability review: the number of backup codes (`DefaultBackupCodeCount` is fixed at 10 while their length is configurable), the user-list and email-search caps (`MaxUserPageSize` 200, `MaxUserSearchResults` 20) and the Valkey permission-version TTL (`permVersionTTL`, 24 h). Leave the TOTP period and digits, token lengths and the minimum secret size fixed  #identity  P3
- [ ] Check two behaviors before going public, neither verified: whether parallel refreshes of one refresh token (two tabs) are told apart from token theft, since no grace window exists and reuse revokes every session, and whether a session has an idle or absolute lifetime beyond the refresh TTL; then decide whether either needs a parameter  #identity  P2
- [ ] Emit spans and metrics for login, refresh, lockout and token reuse through hooks and events  #identity  P3
  plan: [adoption plan, C9](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Add an `Observer` port in `identity` (narrow methods such as login outcome and duration, lockout, token refresh and reuse, 2FA outcome, hash duration) and an `identityotel` adapter on the OpenTelemetry API only, so the library imports no exporter or Prometheus client; extends the C9 item, builds on the hooks and events item  #identity  P3
  plan: [adoption plan, C9](../plans/2026-10-26-better-auth-adoption.md)

Phase D, developer experience and structure.

- [ ] Implement the module migration contract: variadic `migrate.Up`, per-slice version tables, dependency order, `Status` for all, archtest rules  #identity  P2
  adr: [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md)
- [ ] Add `govulncheck` (reachability-aware, complements the Trivy `scan:fs`) and `goleak` (`TestMain` in packages that start goroutines) to the quality gate: new `task vuln` wired into `check`, goleak checks in the relevant test packages  #identity  P2
- [ ] Shared conformance tests for the Postgres and in-memory stores; built together with `identitytest`; the `user`, `auth`, `pat` and `tenancy` suites are done  #identity  P2
  plan: [adoption plan, D4](../plans/2026-10-26-better-auth-adoption.md)
- [ ] `cmd/identity` CLI on `termkit`: `migrate`, `ensure-admin`, `keys generate`, configuration check via `Service.Validate`  #identity  P3
  plan: [adoption plan, D2](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Correct the app-scoped RBAC design: migration is 023 not 019, and update its status  #identity  P3
  review: [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md)
- [ ] Refresh `AGENTS.md` and `doc.go`: add `tenancy`, `serviceaccount` and `scope` to the slices, and state the six consuming projects instead of finance and ralvagym  #identity  P3
  idea: [kit strategy](../ideas/2026-10-26-kit-strategy.md)
- [ ] Design the module contract and transport-neutral endpoint definitions, after hooks and the options constructor have landed  #identity  P3
  idea: [identity as a framework](../ideas/2026-10-26-identity-as-a-framework.md)
- [ ] Decide where cross-kit docs and the extraction ledger live (the platform queue in `identity-service`, or elsewhere) and move the kit strategy there  #identity  P3
  idea: [kit strategy](../ideas/2026-10-26-kit-strategy.md)

Performance.

- [ ] Benchmark `identitygin` against a plain `net/http` handler set over the same use cases: (1) handler-level with `httptest` and stubbed ports to isolate framework overhead (`b.ReportAllocs`), (2) end to end with real Postgres, Valkey and argon2/bcrypt on `POST /login` and token refresh; write the numbers up as a review and use them to decide whether an `identityhttp` adapter is worth building  #identity  P3

Phase E, when a consumer asks (listed here while it is wanted but unscheduled).

- [ ] Extend PATs with scopes mapped to permission codes (and optional per-token rate limit)  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Session device metadata and last-active display; record the last login method  #identity  P3
  plan: [adoption plan, E](../plans/2026-10-26-better-auth-adoption.md)

## Someday

- [ ] Design the `org/` slice (organizations, members, invitations, teams, per-org roles) once finance or ralvagym need customer-level tenants  #identity  P3
  adr: [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md)
- [ ] OIDC provider through `fosite` or `zitadel/oidc` (P4 of the app-scoped RBAC design)  #identity  P3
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
