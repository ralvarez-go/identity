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

1. **Outbox kit, Relay only** ([ADR 0003](../adr/0003-shared-outbox-kit.md)) — extract the
   ordered event relay (the notifier's `event_outbox`, the two `auditbus` copies) into one
   module. The job `Queue` half stays in the notifier until a second consumer needs it: identity
   does not, and an external queue such as River would not cover the Relay anyway. Blocks A3b.
2. **`accounts` table** ([ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md)) —
   migration 027, `auth.AccountStore`, sign-in-methods view. Blocks phase B. Landed 2026-10-27;
   ADR 0002 is accepted. The port, its Postgres and memory adapters, the conformance cases and
   the optional `Deps.Accounts` wiring for the view are in. Linking policy and the OAuth flows
   stay in B1 and B2.
3. **Hooks and events**, in two steps:
   - **A3a, in-process hooks** — typed before/after hooks on use cases (Register, Login,
     ResetPassword, DeleteAccount). Landed 2026-10-27, see
     [the change record](../changes/2026-10-27-hooks.md). No new infrastructure. Needs A4, because hooks are registered
     as options. B2 depends on this and not on the outbox: ADR 0002 §6 removes `accounts` rows
     with an explicit step in the delete flow.
   - **A3b, domain events** — appended through the Relay in the use case's transaction. Needs
     A1 and A6. Gated on a named consumer: audit already exists, and no consumer asks for events
     today. If none does, A3b and A1 move to phase E.
4. **Options constructor** — `New(deps, opts ...Option)` and `identity.With(...)`;
   `NewFromDeps` keeps working. Goes before A3a. Landed 2026-10-27: `Deps` plus
   options, with `NewFromDeps` kept as the deprecated alias; the options are the
   seam hooks will register through. Breaking, see
   [the change record](../changes/2026-10-27-options-constructor.md).
5. **Session freshness** — `RequireFresh(claims, maxAge)`, replacing password re-entry for
   TOTP disable and account deletion. Landed 2026-10-27: access tokens carry the standard
   `auth_time` claim, a refresh carries the session's login time forward instead of stamping a
   new one, and `DisableTOTPFresh`/`DeleteAccountFresh` authorize with it. `Config.FreshSessionAge`
   defaults to 15 minutes (negative disables). The password-taking variants are deprecated.
6. **Transaction port (unit of work)** — new, needs its own ADR. `pgkit.RunInTx` exists, but
   only two stores use it and each inside its own package. A root use case spans several
   stores and the root imports no adapter or driver (`internal/archtest`), so "write the state
   change and append an event atomically" needs a port that carries the transaction without
   exposing `pgx.Tx`. The same question applies to the Relay's `Append`, whose port has no
   third-party imports. Blocks A3b.

### B. Federated and passwordless sign-in

1. OAuth/OIDC relying party: authorization code with PKCE, state and nonce in
   `CeremonyStore`, provider tokens sealed with `SecretBox`, off by default. Needs A2.
   Landed 2026-10-27, see [the change record](../changes/2026-10-27-oauth-sign-in.md).
2. Account linking: link, unlink, last-method guard, pending-user takeover guard, cleanup on
   account deletion. Needs A2 and A3. Landed 2026-10-27, see
   [the change record](../changes/2026-10-27-account-linking.md).
3. Magic link and email OTP as new `OTTKind`s, neutral answer for unknown addresses. Landed
   2026-10-27, see [the change record](../changes/2026-10-27-email-sign-in.md).

### C. Hardening

1. `PasswordPolicy` port with a breach-list check and a denylist.
2. Argon2id `PasswordHasher` adapter, rehash on login through `NeedsRehash`.
3. **Per-flow rate-limit rules** — each flow (password, 2FA, magic link, OAuth callback,
   reset) declares its own limit, enforced through the `ratelimit` kit; today only password and
   2FA attempts are throttled inside `identity`. The mechanism lands before B1 and B3, and each
   new flow ships with its limit: magic link sends mail and the OAuth callback takes a redirect,
   both unauthenticated. Better Auth's model to copy: a default window
   plus per-path rules (sign-in 3 per 10 s, two-factor paths likewise), a rule that may be a
   function or switched off for a path, and in-process server calls exempt from limits.
4. **`identitygin` audit** — trusted origins (with wildcards) and open-redirect validation of
   callback URLs, CSRF including Fetch Metadata checks, cookie attributes and prefixes, cross
   subdomain cookies, client-IP resolution behind proxies (a configured trusted header or
   trusted proxy list, not the spoofable leftmost `X-Forwarded-For`), IPv6 grouping for rate
   limits, and whether `RequestEmailChange` answers neutrally as registration does. Read-only
   and cheap, so it runs before B1. Spot check on 2026-10-27, not the audit: `identitygin`
   already has `RequireSameOrigin` (Fetch Metadata with an `AllowedOrigins` fallback), takes the
   IP from gin's `ClientIP()` (trusted-proxy configuration is the engine's), and sets cookies
   `HttpOnly`, `SameSite=Strict`. The last one may break the OAuth and magic-link return
   navigation, which is cross-site; check whether the `state` binding needs a cookie. The module
   is `../identitygin`, a separate repo: findings go in a review here, and its own backlog needs
   the owner's go-ahead.
5. Admin ban with reason and expiry; impersonation with an audit actor and an `act` claim.
6. **Trusted-device 2FA** ("remember this device" for a bounded time). A grep for trusted or
   remembered devices finds nothing, so it does not exist; read the 2FA flow before scoping.
7. **Usernameless passkey sign-in** — partly there: the ceremony finish accepts an empty
   expected user for discoverable credentials (`webauthn.go`, `auth/service_webauthn.go`), but
   `BeginWebAuthnLogin` still takes an email. Likely a begin-step use case plus an
   `identitygin` route; confirm by reading the code. Earlier than its P3 suggests.
8. **Secret rotation** — split: the `SecretBox` and `CeremonySigningKey` key versions land
   before B1 (provider tokens, `state` and `nonce` are born versioned); `BackupCodePepper` and
   the rotation procedure can follow. Better Auth supports versioned secrets: new data carries a key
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
   code that touches identity. Landed 2026-10-27: `user/memory`, `auth/memory` (now the whole
   store surface, not only the fast stores), `pat/memory` and `tenancy/memory`, an in-memory
   `AttemptLimiter`, and `identitytest` over them; a conformance suite per slice
   (`user/storetest`, `auth/storetest`, `pat/storetest`, `tenancy/storetest`) keeps each
   in-memory store from drifting, and `internal/archtest` refuses production imports of
   `identitytest`. First in the sequence; D4 is built with it.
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
A4 options ──► A3a hooks ──► B2 linking
A2 accounts ──► B1 OAuth ──► B2
A5 freshness (auth_time), C3 limits, C4 audit, C8 SecretBox ──► B1, B3
A6 tx port + A1 Relay ──► A3b events      (only if a consumer names the need)
D1/D4 first; the rest of C and D — independent of each other
E — after a consumer names the need
```

## Sequence

Reordered on 2026-10-27; item numbers are unchanged so the backlog links still hold.

1. **Cheap and unblocking:** D6 doc drift (with the app-scoped RBAC design correction), D1 with
   D4, `govulncheck` and `goleak` from the backlog, and the C4 audit as a review. D1 landed on
   2026-10-27; the conformance half of D4 landed with it, for `user`, `auth`, `pat` and
   `tenancy`.
2. **Foundations for B:** A2, A4 and A5 (all landed 2026-10-27), and the
   `SecretBox`/`CeremonySigningKey` part of C8.
3. **Hooks and, if wanted, events:** A3a; then the A6 ADR, A1 and A3b.
4. **B, each flow with its limit:** the C3 mechanism (landed 2026-10-27, see
   [the change record](../changes/2026-10-27-flow-limits.md)), then B1 and B3, then B2.
5. **The rest of C, D2, D3, D5.**
6. **E.**

Why the order changed: the transaction port (A6) was missing from the plan and blocks events;
the Queue half of the outbox has a single consumer; hooks are registered through the options
constructor; new unauthenticated flows should not ship without their rate limits; and D1 is
needed by the exit criteria and costs little.

## Not verified yet

Check these before the item that depends on them is scoped:

- Trusted-device 2FA (C6) and discoverable passkeys (C7): only grepped, not read. The first is
  absent; the second is partly there.
- What `identitygin` does today for origins, CSRF and cookies (C4): read on 2026-10-27, see the
  [audit](../reviews/2026-10-27-identitygin-audit.md). What stays unverified is how the consumers
  mount and configure it.
- How an external Postgres queue (for example River) compares with the Relay (A1). `pgkit` has
  `RunInTx`, so the open question in [ADR 0003](../adr/0003-shared-outbox-kit.md) is now the
  transaction port (A6), not the helper. The River comparison matters only if the Queue is
  extracted, which this plan defers.
- Which consumer needs domain events (A3b).
- How much of the `goose` indirect dependency list consumers actually pay for (D3).
- Better Auth coverage: the plugin, hook, session, database, rate-limit and security pages,
  the home page and the documentation index were read. Individual plugin pages other than
  organization were not, so each plugin's exact behaviour is from memory until its page is read
  for the item that adopts it.

## Exit criteria

- [ ] ADR 0001, 0002 and 0003, and the transaction-port ADR from A6, accepted or superseded,
  none left `proposed`
- [ ] A consumer signs in with a provider and links it to an existing account in a test that
  uses only `identitytest` and no database container
- [ ] If A3b goes ahead: a registration produces exactly one outbox event, and none when the
  transaction rolls back
- [ ] The pending-user takeover case is covered by a test that fails without the guard
- [ ] `identitygin` audit written up and its findings in the backlog
- [ ] Every item above is done, dropped with a reason, or moved to Someday
