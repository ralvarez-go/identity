# identity backlog

Sequencing and blockers: [Better Auth adoption plan](../plans/2026-10-26-better-auth-adoption.md).
Origin of the first batch: [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md).
Phase letters (A to E) refer to the plan.

## Doing

## Next

Phase A, foundations.

- [ ] Extract the shared outbox kit (queue plus ordered event relay) from the notifier's code, notifier adopts it on its existing tables, identity is the first new consumer. First resolve the two open questions in the ADR: compare an external Postgres queue (for example River), and check whether `pgkit` has a transaction helper  #identity  P1
  adr: [ADR 0003](../adr/0003-shared-outbox-kit.md)
- [ ] Add the core `accounts` table (migration 027), `auth.AccountStore`, its Postgres adapter and the sign-in-methods view  #identity  P1
  adr: [ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md)
- [ ] Add typed before/after hooks on use cases (Register, Login, ResetPassword, DeleteAccount) and domain events appended through the outbox in the use case's transaction; needs the outbox kit  #identity  P1
  plan: [adoption plan, A3](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Replace the 18-argument `identity.New` with `New(deps, opts ...Option)` and `identity.With(...)`; keep `NewFromDeps` working  #identity  P2
  plan: [adoption plan, A4](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Add session freshness: `RequireFresh(claims, maxAge)`, and use it for TOTP disable and account deletion instead of re-asking the password  #identity  P2
  plan: [adoption plan, A5](../plans/2026-10-26-better-auth-adoption.md)

## Later

Phase B, federated and passwordless sign-in.

- [ ] OAuth/OIDC relying party adapter: authorization-code with PKCE, state and nonce in `CeremonyStore`, provider tokens sealed with `SecretBox`, off by default  #identity  P1
  adr: [ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md)
- [ ] Account linking use cases: link, unlink, last-method guard, pending-user takeover guard, cleanup on account deletion  #identity  P1
  adr: [ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md)
- [ ] Magic link and email OTP sign-in as new `OTTKind`s, with the same neutral answer for unknown addresses as registration  #identity  P2
  plan: [adoption plan, B3](../plans/2026-10-26-better-auth-adoption.md)

Phase C, hardening.

- [ ] Audit `identitygin` for trusted origins and open-redirect validation, CSRF with Fetch Metadata, cookie attributes and prefixes, cross-subdomain cookies, client-IP resolution behind proxies, and neutral answers on email change; write the findings up as a review  #identity  P2
  plan: [adoption plan, C4](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Per-flow rate-limit rules through the `ratelimit` kit for password, 2FA, magic link, OAuth callback and reset  #identity  P2
  plan: [adoption plan, C3](../plans/2026-10-26-better-auth-adoption.md)
- [ ] `PasswordPolicy` port with a breach-list check (Have I Been Pwned range API) and a denylist  #identity  P2
  plan: [adoption plan, C1](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Argon2id `PasswordHasher` adapter with rehash-on-login via `NeedsRehash`, removing the 72-byte password cap  #identity  P2
  plan: [adoption plan, C2](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Admin ban with reason and expiry, and impersonation with an audit actor and an `act` claim  #identity  P2
  plan: [adoption plan, C5](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Check for, then add, trusted-device 2FA ("remember this device" for a bounded time)  #identity  P3
  plan: [adoption plan, C6](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Check whether WebAuthn supports discoverable credentials; if not, scope usernameless passkey sign-in  #identity  P3
  plan: [adoption plan, C7](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Key versioning and a rotation procedure for `BackupCodePepper`, `CeremonySigningKey` and the `SecretBox`, with lazy re-encryption on write  #identity  P2
  plan: [adoption plan, C8](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Emit spans and metrics for login, refresh, lockout and token reuse through hooks and events  #identity  P3
  plan: [adoption plan, C9](../plans/2026-10-26-better-auth-adoption.md)

Phase D, developer experience and structure.

- [ ] `identitytest`: in-memory user and token stores, `NewTestService`, `CreateUser` and `LoginAs` helpers, so consumers test without a Postgres container  #identity  P2
  plan: [adoption plan, D1](../plans/2026-10-26-better-auth-adoption.md)
- [ ] Implement the module migration contract: variadic `migrate.Up`, per-slice version tables, dependency order, `Status` for all, archtest rules  #identity  P2
  adr: [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md)
- [ ] Shared conformance tests for the Postgres and in-memory stores  #identity  P3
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
