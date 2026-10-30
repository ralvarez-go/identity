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

## Update 2026-10-29: the tenant model against Better Auth

Checked on 2026-10-29 against the Better Auth docs for the [organization](https://www.better-auth.com/docs/plugins/organization),
[admin](https://www.better-auth.com/docs/plugins/admin) and [API key](https://www.better-auth.com/docs/plugins/api-key) plugins, to compare
[ADR 0009](../adr/0009-tenants-above-pools.md) (tenant → pool → application) with their schema. What the pages state, in short:

- **Organization plugin tables.** `organization` (`id`, `name`, `slug` unique, `logo`, `metadata`, `createdAt`); `member` (`userId`, `organizationId`, `role` as one string, `createdAt`);
  `invitation` (`email`, `inviterId`, `organizationId`, `role`, `status`, `createdAt`, `expiresAt`, optional `teamId`); with teams, `team` (`name`, `memberCount` described as a durable count
  that enforces team capacity, `organizationId`) and `teamMember`; with dynamic access control, an `organizationRole` table. The `session` table gains `activeOrganizationId` and `activeTeamId`.
- **Limits and policy.** `allowUserToCreateOrganization` (default true, can be a function of the user), `organizationLimit` (default unlimited), `membershipLimit` (default 100), `invitationExpiresIn`
  (default 48 hours), `creatorRole` (default `owner`).
- **Admin plugin.** `user` gains `role`, `banned`, `banReason`, `banExpires`; `session` gains `impersonatedBy`. The default permissions are `user`: create, list, set-role, ban, impersonate,
  **impersonate-admins**, delete, set-password, set-email, get, update; `session`: list, revoke, delete.
- **API keys.** Rate limits, a remaining count with refill, expiry, metadata, permissions, custom prefix, multiple configurations, secondary storage, and keys **owned by an organization** as well as by a user.

### Mapping

| Better Auth | Here | Difference that matters |
|---|---|---|
| `user` (global) | `users` per pool; email unique per pool | Their user is one identity for every organization; ours never crosses a tenant |
| `organization` | `tenant` (ADR 0009) | Theirs is created by end users at runtime and has a `slug`; ours is created by an operator or the platform and has a `code` |
| `member` (`role` string) | `app_memberships` (user, application, status) and per-application roles | Ours answers "may this user enter this application"; theirs answers "what is this user in this organization" |
| `invitation`, `team`, `teamMember` | none; shelved in the [membership idea](../ideas/2026-10-29-org-memberships.md) | A gap on purpose until a consumer needs structure inside a tenant |
| `organizationRole` (dynamic) | application role catalog | No roles created by a tenant at runtime |
| `session.activeOrganizationId` | session bound to `(pool, application)`; the pool is resolved at the edge and never a claim | Theirs lives in the session row; ours is derived from the host so a client cannot choose it |
| `user.banned`, `banReason`, `banExpires` | account suspension with reason and end; pool suspension planned (ADR 0009) | Ours also plans suspension of a pool and, through it, of a tenant |
| `session.impersonatedBy` | impersonation with an `act` claim and an impersonation policy | Equivalent in intent |
| org-owned API keys | service accounts per application with a pool-prefixed client id, rotation overlap and revoke by application | Ours are bound to an application and a pool |
| `organizationLimit`, `membershipLimit` | `max_pools`, `max_applications` per tenant, set only by the platform | Theirs are options of the code; ours are rows the tenant cannot raise |

### What it suggests

- **Ahead:** a data-level boundary (pools, composite foreign keys, forced row-level security with a deploy gate), credentials bound to the application, ceilings that only narrow with approvals for widening, and a root tenant for operators inside the same model.
- **Behind, by design:** one account in several organizations, invitations, teams, runtime roles and an active organization in the session. All sit in the shelved membership idea.
- **Impersonation, checked:** Better Auth gates impersonating an administrator behind its own permission (`impersonate-admins`). Here `Impersonate` already refuses an administrator as the target as a built-in rule (`impersonation.go`), before `WithImpersonationPolicy` runs, so nothing is implied and nothing needs borrowing; the only gap is that there is no way to allow it, which is the safer side.
- **Worth borrowing:** a stored `memberCount`, which suggests keeping per-tenant counters next to `max_pools` and `max_applications` instead of counting rows under the lock (added to the tenant-layer item of the backlog).
- **Naming risk, unchanged:** their "organization" is an end-user structure; our `tenant` is an operator-managed customer. If a membership layer returns inside a tenant it needs a different name.

Not re-checked here: the SSO, OIDC provider and MCP plugins, and the per-version differences of the schema (the pages describe the current release).
