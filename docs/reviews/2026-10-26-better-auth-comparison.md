---
status: done
project: identity
date: 2026-10-26
related: [adr/0001-feature-modules-own-slice-ports-and-migrations.md, adr/0002-accounts-table-for-federated-sign-in.md, designs/2026-10-10-app-scoped-rbac-hybrid.md]
---

# Better Auth comparison: what to adopt, extend or leave (2026-10-26)

Compared the module (user, auth, pat, tenancy, serviceaccount, scope; migrations 001-026)
against Better Auth 1.7.x. The plugin, hook, session and database parts were checked
against its docs; the rest of the plugin catalogue is from memory and should be re-checked
before work starts. Follow-up work is in [the backlog](../backlog/identity.md).

## Verdict

`identity` is ahead on security hardening: refresh rotation with reuse detection, atomic
lockout, timing-equalised unknown-email path, sealed TOTP secrets, a WebAuthn ceremony store,
hashed bearer secrets, audit with outcomes, PATs and service accounts. It is behind on
breadth and extensibility: no social login or OIDC relying party, no magic link or email
OTP, no account linking, no hooks or events, no way to add a feature without editing core,
and an 18-argument `identity.New` over a root `Service` with about 70 methods.

## Adopt or extend

| Area | Better Auth | Here | Action |
|---|---|---|---|
| Federated sign-in | `account` table, generic OAuth, social providers | none | [ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md), then an OAuth/OIDC relying party |
| Linking | trusted-provider auto-link | none | policy and pending-user takeover guard in ADR 0002 |
| Hooks | request `before`/`after`, `databaseHooks` | `MailErrorHook`, audit | typed use-case hooks plus outbox events |
| Passwordless | magic link, email OTP | `OTTKind` exists | new kinds and two use cases |
| Password policy | haveibeenpwned plugin | length only | `PasswordPolicy` port, breach check |
| Hashing | scrypt default | bcrypt, 72-byte cap | argon2id adapter, `NeedsRehash` already exists |
| Session freshness | `freshAge` | password re-asked per call | `RequireFresh` check |
| Admin | ban with reason and expiry, impersonation | `StatusSuspended`, no reason | extend status, add impersonation with `act` |
| API keys | permissions, rate limits, metadata | PAT: name and expiry | scopes mapped to permission codes |
| Organizations | organization plugin | pools and applications | separate `org/` slice, see below |
| OIDC provider | oidc-provider, mcp | designed, not built | already P4 in the app-scoped RBAC design |
| Plugin model | runtime endpoints, schema, hooks | none | modules per [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md) |

Left alone: stateless cookie-cache sessions (JWT plus revocable refresh is the better trade
for services), the generic database adapter (typed ports and sqlc are kept), client SDK and
ORM adapters, and phone/SMS, anonymous, one-tap, Stripe and SIWE until a product asks.

## Organizations are not tenancy

`tenancy` pools and applications are operator-created and few: which credentials a user has
and which app they may enter. A Better Auth organization is created by end users at runtime;
a user belongs to many, with a role in each. Overloading `Application` and `Membership` would
give them two meanings, so organizations get a sibling `org/` slice in the same module
(ADR 0001), only when a consumer needs customer-level tenants.

## Housekeeping found

- `AGENTS.md` pointed at `docs/adr/` and `docs/backlog/`, which did not exist. Both now do.
- The app-scoped RBAC design names its migration `019_...` but it shipped as `023_...`, and the
  doc is still `status: draft`.
- `go.mod` carries a long indirect list from `goose` and the test helpers (ClickHouse, YDB,
  Vertica and others). How much of it consumers actually pay for was not measured.
