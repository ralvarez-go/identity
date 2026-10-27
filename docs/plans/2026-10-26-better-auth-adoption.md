---
status: draft
project: identity
date: 2026-10-26
related: [reviews/2026-10-26-better-auth-comparison.md, adr/0001-feature-modules-own-slice-ports-and-migrations.md, adr/0002-accounts-table-for-federated-sign-in.md, adr/0003-shared-outbox-kit.md, ideas/2026-10-26-identity-as-a-framework.md, ideas/2026-10-26-kit-strategy.md, backlog/identity.md]
---

# Better Auth adoption: everything that is left

Sequences every item taken from the [Better Auth comparison](../reviews/2026-10-26-better-auth-comparison.md)
and the follow-up pass over the module and its sibling kits. Items live in
[the backlog](../backlog/identity.md); this plan only orders them and says what blocks what.

## Scope

In: the user-facing features and platform pieces below, in five phases.

Out, on purpose: stateless cookie-cache sessions (JWT plus a revocable refresh token is the
better trade for services), a generic database adapter (typed ports and sqlc stay), client SDK
and ORM adapters, phone/SMS, anonymous users, one-tap, Stripe and SIWE. Revisit any of them
only when a product asks.

Rule that applies throughout: extend a kit only when a second consumer imports it
(`AGENTS.md`). Phases A to C are justified by finance, ralvagym and repuestos using identity
today; phase E is gated on a named consumer.

## Phases

### A. Foundations (no new user-facing feature)

1. **Outbox kit** ([ADR 0003](../adr/0003-shared-outbox-kit.md)) — extract the notifier's
   queue and event relay into one module. Blocks the events item below.
2. **`accounts` table** ([ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md)) —
   migration 027, `auth.AccountStore`, sign-in-methods view. Blocks phase B.
3. **Hooks and events** — typed before/after hooks on use cases; domain events appended
   through the outbox in the use case's transaction. Needs 1.
4. **Options constructor** — `New(deps, opts ...Option)` and `identity.With(...)`;
   `NewFromDeps` keeps working.
5. **Session freshness** — `RequireFresh(claims, maxAge)`, replacing password re-entry for
   TOTP disable and account deletion.

### B. Federated and passwordless sign-in

1. OAuth/OIDC relying party: authorization code with PKCE, state and nonce in
   `CeremonyStore`, provider tokens sealed with `SecretBox`, off by default. Needs A2.
2. Account linking: link, unlink, last-method guard, pending-user takeover guard, cleanup on
   account deletion. Needs A2 and A3.
3. Magic link and email OTP as new `OTTKind`s, neutral answer for unknown addresses.

### C. Hardening

1. `PasswordPolicy` port with a breach-list check and a denylist.
2. Argon2id `PasswordHasher` adapter, rehash on login through `NeedsRehash`.
3. **Per-flow rate-limit rules** — each flow (password, 2FA, magic link, OAuth callback,
   reset) declares its own limit, enforced through the `ratelimit` kit; today only password and
   2FA attempts are throttled inside `identity`. Better Auth's model to copy: a default window
   plus per-path rules (sign-in 3 per 10 s, two-factor paths likewise), a rule that may be a
   function or switched off for a path, and in-process server calls exempt from limits.
4. **`identitygin` audit** — trusted origins (with wildcards) and open-redirect validation of
   callback URLs, CSRF including Fetch Metadata checks, cookie attributes and prefixes, cross
   subdomain cookies, client-IP resolution behind proxies (a configured trusted header or
   trusted proxy list, not the spoofable leftmost `X-Forwarded-For`), IPv6 grouping for rate
   limits, and whether `RequestEmailChange` answers neutrally as registration does. Not
   audited yet; findings go to the `identitygin` backlog.
5. Admin ban with reason and expiry; impersonation with an audit actor and an `act` claim.
6. **Trusted-device 2FA** ("remember this device" for a bounded time). First check that none
   exists.
7. **Usernameless passkey sign-in** — check whether discoverable credentials are supported
   before scoping.
8. **Secret rotation** — Better Auth supports versioned secrets: new data carries a key
   version, decryption looks the key up by version, and old data is re-encrypted lazily on next
   write. Here the `BackupCodePepper` doc says changing it invalidates every peppered code, and
   `CeremonySigningKey` and the `SecretBox` (`enc:v1:`) have no rotation path either. Add key
   versions and a rotation procedure; JWT signing keys already rotate through the key set.
9. **Instrumentation** — Better Auth documents telemetry and (experimental) instrumentation.
   Emit spans and metrics for login, refresh, lockout and token reuse through the hooks and
   events of A3, following the `observability-architect` conventions, with no secrets in
   attributes.

### D. Developer experience and structure

1. **`identitytest`** — in-memory `user.Store` and token stores, `NewTestService`,
   `CreateUser` and `LoginAs` helpers, so consumers stop needing a Postgres container to test
   code that touches identity. Today only `auth/memory` exists, for the permission cache,
   pre-auth and ceremonies.
2. **`cmd/identity` CLI** on `termkit`: `migrate`, `ensure-admin`, `keys generate`, and a
   configuration check that runs `Service.Validate`.
3. **Module migration contract** ([ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md)):
   variadic `migrate.Up`, per-slice version tables, dependency order, `Status` for all,
   archtest rules.
4. **Adapter conformance tests** shared by the Postgres and in-memory stores, in the manner of
   the notifier's conformance suite.
5. **Module contract and transport-neutral endpoints** — design only, see
   [identity as a framework](../ideas/2026-10-26-identity-as-a-framework.md). Decide after A3
   and A4 land: hooks plus the options constructor may deliver most of it.
6. **Doc drift** — `AGENTS.md` and `doc.go` list the slices as `user`, `auth` and `pat`
   (`tenancy`, `serviceaccount` and `scope` are missing) and name two consumers where
   `go.mod` shows six projects. See the [kit strategy](../ideas/2026-10-26-kit-strategy.md).

### E. On demand (named consumer required)

PAT scopes mapped to permission codes; session device metadata and last-login method; the
`org/` slice (organizations, members, invitations, teams, per-org roles); OIDC provider
through `fosite` or `zitadel/oidc`, as already designed in
[app-scoped RBAC §9](../designs/2026-10-10-app-scoped-rbac-hybrid.md); SAML SSO and SCIM;
device-authorization flow; username sign-in; several signed-in accounts in one browser.

From the 2026-10-26 pass over better-auth.com (the 1.7 documentation index lists 44 plugins):
agent and MCP authentication, an OAuth 2.1 provider with client registration through a
client ID metadata document, token exchange and agent delegation (an `act` claim, shared with
impersonation in C5) — relevant because `mcpkit` consumers exist and the OIDC provider above
is already wanted; a one-time-token handoff to carry a session between applications (finance
to ralvagym) under the one-login design; captcha or bot checks as a hook; translated mail
through the `EmailComposer`; exporting audit events to a SIEM (Better Auth sells this as a
paid log drain); disposable-email checks as a registration hook. The OAuth callback errors
Better Auth names (`state_mismatch`, `account_not_linked`, `account_already_linked_to_different_user`,
and the like) are a good starting catalogue for B1.

## Order and blockers

```
A1 outbox ──► A3 hooks/events ──► B2 linking
A2 accounts ──► B1 OAuth ──► B2
A4, A5, B3, C*, D* — independent of each other
E — after a consumer names the need
```

D1 (`identitytest`) is cheap and unblocks testing for every later phase; do it early even
though it is not on the critical path.

## Not verified yet

Check these before the item that depends on them is scoped:

- Whether trusted-device 2FA already exists (C6): only grepped, not read.
- Whether WebAuthn supports discoverable credentials (C7).
- What `identitygin` does today for origins, CSRF and cookies (C4): not read.
- Whether `pgkit` has a transaction helper, and how an external Postgres queue (for example
  River) compares with the proposed outbox kit (A1, [ADR 0003](../adr/0003-shared-outbox-kit.md)).
- How much of the `goose` indirect dependency list consumers actually pay for (D3).
- Better Auth coverage: the plugin, hook, session, database, rate-limit and security pages,
  the home page and the documentation index were read. Individual plugin pages other than
  organization were not, so each plugin's exact behaviour is from memory until its page is read
  for the item that adopts it.

## Exit criteria

- [ ] ADR 0001, 0002 and 0003 accepted or superseded, none left `proposed`
- [ ] A consumer signs in with a provider and links it to an existing account in a test that
  uses only `identitytest` and no database container
- [ ] A registration produces exactly one outbox event, and none when the transaction rolls
  back
- [ ] The pending-user takeover case is covered by a test that fails without the guard
- [ ] `identitygin` audit written up and its findings in the backlog
- [ ] Every item above is done, dropped with a reason, or moved to Someday
