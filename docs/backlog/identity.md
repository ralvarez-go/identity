# identity backlog

Sequencing and blockers: [Better Auth adoption plan](../plans/2026-10-26-better-auth-adoption.md).
Origin of the first batch: [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md).
Phase letters (A to E) refer to the plan.

## Doing

D1, A2, A4, A5, C8 (keys), C4, A3a, C3, B1, B2, B3 and most of C (password policy, Argon2id, suspension details, impersonation, email-change hardening, the refresh grace window) closed on 2026-10-27, together with the `identitygin` routes and hardening (see [done/2026-10.md](done/2026-10.md)). Nothing from that day is released or pushed.

## Next

Phase B is done in this repo: OAuth sign-in, account linking and email sign-in, on top of the
foundations (accounts, options constructor, session freshness), the key versions, the hooks and
the per-flow limits. What is left is publishing the ecosystem
under a vanity import path (ADR 0005), which starts with a few decisions, and then the release;
the consumers then adopt the new features. Everything since v2.15.0 is unreleased, and so is everything
in `identitygin` since its last tag: its `go.mod` still pins `identity` v2.13.0 while the code uses
newer APIs, so it builds only inside the temporary `libraries/go/go.work` (delete it and its
`go.work.sum` when done) until identity is released.

- [ ] Decide the publication questions that block the release and accept ADR 0005: the first version of the new path (recommended `/v3` at v3.0.0; the path change already breaks imports, so `New` can ride on it), personal account or organization and its name (recommended `ralvarez-go` if one is created), whether the notifier is a service or a library, and whether the README mentions AI assistance  #identity  P1
  adr: [ADR 0005](../adr/0005-vanity-import-path-and-publication.md)
  plan: [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md)
- [ ] Release the work since v2.15.0 under the new path (the CHANGELOG has no 2.15.0 section: fold what that tag shipped out of Unreleased first); check the public API with `git diff v2.15.0`, cut it with `task tag`; waits for the decision above and for the migration items. Then release `identitygin` (bump its `require` to the new identity first), and list the changes consumers must act on in the release notes: `Cookies` are `Secure` by default (`Insecure` is the opt-out; finance passes `Secure: cookieSecure`, so a development value of false now needs `Insecure: !cookieSecure`), an email-change request now sends two mails (the notice to the old address first), the length error of `ValidatePasswordPolicy` gains a wrapping prefix, `RequestEmailChange` is deprecated for `RequestEmailChangeFresh`, and migration 028 must be run  #identity  P1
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

- [ ] OAuth leftovers: a non-OIDC provider adapter (GitHub), refreshing and updating stored provider tokens, and a per-provider opt-out of the 2FA step if a consumer needs one  #identity  P3
  change: [OAuth sign-in](../changes/2026-10-27-oauth-sign-in.md)

Phase C, hardening.

- [ ] Rework the login lockout key: `loginKey(email)` lets anyone who knows an address lock its owner out; consider email plus client IP, or a step-up (CAPTCHA) before the lockout, once trusted-proxy IP is dependable  #identity  P3
  review: [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)

- [ ] Add trusted-device 2FA (none exists, a grep finds nothing; read the 2FA flow first) ("remember this device" for a bounded time)  #identity  P3
  plan: [adoption plan, C6](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Usernameless passkey sign-in: the ceremony finish already accepts discoverable credentials, `BeginWebAuthnLogin` still takes an email; add the begin step and the route  #identity  P2
  plan: [adoption plan, C7](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Rotation for `BackupCodePepper`: it is one key today, so changing it invalidates every peppered backup code; add a versioned keyring the way `SecretBox` and `CeremonySigningKey` have one (C8c, deferred until a consumer needs it)  #identity  P3
  plan: [adoption plan, C8](../plans/2026-10-26-better-auth-adoption.md)
  change: [key versions](../changes/2026-10-27-key-versions.md)
- [ ] Make three more values configurable, from the configurability review: the number of backup codes (`DefaultBackupCodeCount` is fixed at 10 while their length is configurable), the user-list and email-search caps (`MaxUserPageSize` 200, `MaxUserSearchResults` 20) and the Valkey permission-version TTL (`permVersionTTL`, 24 h). Leave the TOTP period and digits, token lengths and the minimum secret size fixed  #identity  P3
- [ ] Emit spans and metrics for login, refresh, lockout and token reuse through hooks and events  #identity  P3
  plan: [adoption plan, C9](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Add an `Observer` port in `identity` (narrow methods such as login outcome and duration, lockout, token refresh and reuse, 2FA outcome, hash duration) and an `identityotel` adapter on the OpenTelemetry API only, so the library imports no exporter or Prometheus client; extends the C9 item, builds on the hooks and events item  #identity  P3
  plan: [adoption plan, C9](../plans/2026-10-26-better-auth-adoption.md)

Phase C follow-ups (from the 2026-10-27 batch).

- [ ] Adopt the new features in the consumers once released (finance-platform, ralvagym, repuestos-edge-insiders, identity-service, notifier-service, the two `-bus` modules): `TrustProxies` and `CheckTrustedProxies` at startup, `Insecure` in place of `Secure`, `RejectImpersonation` on the password, TOTP and passkey routes, `RequestEmailChangeFresh`, `RefreshReuseGrace` (a few seconds) with the client retrying on `ErrTokenRotated`, `WithPasswordPolicy` with `hibp` and `denylist`, `SuspendAccountFor`, and a move from bcrypt to `argon2id` (size `MaxConcurrent` x `MemoryKiB` for each process; do not go back to bcrypt once users hold passwords over 72 bytes)  #identity  P2
  change: [Argon2id hasher](../changes/2026-10-27-argon2id-hasher.md)
  change: [impersonation](../changes/2026-10-27-impersonation.md)
- [ ] identitygin: impersonation routes (start with a reason, end), written as the access cookie so leaving restores the administrator through their refresh cookie, and give `Audit` the actor as a detail so an impersonated request is recorded with both ids  #identitygin  P2
  change: [impersonation](../changes/2026-10-27-impersonation.md)
- [ ] identitygin: the email-change routes on `RequestEmailChangeFresh` (stale session is a 401, an impersonation a 403); the use case had no route before  #identitygin  P2
  change: [email change hardening](../changes/2026-10-27-email-change-hardening.md)
- [ ] identityclient and mcpkit: expose `Claims.Actor`. A service that validates the JWT itself sees an impersonation token as the user's unless it reads the `act` claim, and decides for its own sensitive actions  #identity  P2
  change: [impersonation](../changes/2026-10-27-impersonation.md)
- [ ] Impersonation leftovers: a lifetime shorter than the access token's for the impersonation token, and refusing a target by policy (opted out, a customer tier) through a ready-made option instead of a `Before` hook  #identity  P3
  change: [impersonation](../changes/2026-10-27-impersonation.md)
- [ ] Suspension leftovers: a sweep (`ReactivateExpired`) for accounts nobody signs in to, whose stored status stays `suspended` after the end passes; `ListUsers` filters by suspended and expired; a hook on suspend  #identity  P3
  change: [suspension details](../changes/2026-10-27-suspension-details.md)
- [ ] Password policy leftovers: refuse a password that contains the user's email or name, check an already-set password against the breach list at login (and ask for a change), and run the `hibp` adapter once against the real API by hand (the tests use a local server)  #identity  P3
  change: [password policy](../changes/2026-10-27-password-policy.md)
- [ ] Argon2id leftovers: check the PHC strings against the reference `argon2` CLI (the tests build them with the same library), a report of how many users still hold a bcrypt hash, and decide whether v3 makes Argon2id the default hasher  #identity  P3
  change: [Argon2id hasher](../changes/2026-10-27-argon2id-hasher.md)
- [ ] Move the other repos to the toolchain identity now uses (Go 1.27.3 and betteralign 0.15.4 in `mise.toml`; `identitygin`'s `mise.toml` pins Go 1.27.1, which `govulncheck` reports for 12 standard-library advisories, 9 reachable). Betteralign 0.15.1 cannot read Go 1.27.3 export data, so bump both together, and reinstall the other `go:` tools if they fail the same way. The only remaining advisory, GO-2026-5932 (`x/crypto/openpgp` is unmaintained), has no fix and is not imported  #identitygin  P2
  change: [vulnerability scan and leak check](../changes/2026-10-27-vuln-and-leak-gate.md)
- [ ] identitygin: `task check` fails on `betteralign` for `errorRule` (it has since before 2026-10-27; the fix is keyed literals in `errorRules`)  #identitygin  P3

Phase D, developer experience and structure.

- [ ] Implement the module migration contract: variadic `migrate.Up`, per-slice version tables, dependency order, `Status` for all, archtest rules  #identity  P2
  adr: [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md)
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
