---
status: active
project: identity
date: 2026-10-10
related: [reviews/2026-10-10-contract-first-vs-in-process.md, designs/2026-10-10-identity-proto-module-sketch.md]
---

# App-scoped identity: hybrid RBAC across apps (2026-10-10)

Status: **design, partly implemented.** Migration 023, the `tenancy` slice (pools,
applications, memberships) and application-scoped role and permission operations exist.
The OIDC provider (P4) does not. The phases below have not been checked one by one against
the code, so the document stays `draft` until they are.

Scope: how `identity` can be reused by several first-party applications
(finance-platform, repuestos-edge-insiders, …) under **one login**, while keeping
**per-user, per-app roles and entitlements** and **per-app role → permission
catalogs**.

This is the **authorization** half of the SSO story. The **protocol /
deployment** half (identity as an OIDC provider, `identityd`, fosite vs an
external IdP) is deliberately out of scope here and covered by
`2026-07-01-spec.md` §10 ("The optional network phase").

---

## 1. Problem

`identity`'s RBAC is a **single flat namespace**:

- `roles.code` is globally unique (`roles_code_active_idx`, migration 002).
- `permissions.code` is globally unique (`permissions.code UNIQUE`, migration 002).
- `UserRoleStore.ListRolesForUser(ctx, userID)` returns every role a user holds,
  with no application dimension.
- `UserPermissionResolver.GetPermissionsForUser(ctx, userID)` resolves the union
  of all roles → permissions, with no application dimension.
- Consuming apps seed their own catalog into these global tables via
  `app.EnsurePermissions` / `app.EnsureRole`, matched **by code**.

This is fine while every app has its **own** identity database, which is the case
today (finance and repuestos each run their own migrations against their own
Postgres).

The moment one identity is **shared** across apps — the prerequisite for one
login — this breaks in three concrete ways:

1. **Code collisions.** `EnsureRole("admin")` in finance and
   `EnsureRole("admin")` in repuestos resolve to the *same* role row. Any shared
   or overlapping permission code collides the same way.
2. **Role flattening.** `ListRolesForUser` returns roles from *all* apps in one
   list. "Admin in finance" is indistinguishable from "admin anywhere".
3. **Leaked authority.** finance's `domain/authz/identityrole.Resolver` decides
   `SystemRole` by scanning `ListUserRoles` for the global
   `identityauth.RoleCodeAdmin`. Under a shared identity, a repuestos admin would
   read as a finance `SystemAdmin`. The reverse is equally true.

There is also **no concept of belonging to an app at all** — nothing answers
"may this user use app X, regardless of role?" — and no place for per-app,
per-user entitlements.

---

## 2. Goal / non-goals

**Goal**

- One identity (users, credentials, sessions, SSO login) reused by all apps.
- Per-user, per-app roles, resolved from a single token.
- Per-app role → permission catalogs, seeded by each app.
- Per-user app membership / entitlements ("can this user use app X?").
- A stable boundary that keeps apps' own authorization intact.

**Non-goals**

- identity learning about app resources (profiles, orders, inventory items).
- Replacing app-level, resource-scoped ACLs (see §6).
- Implementing the OIDC provider protocol or its deployment (see §9 and spec §10).

---

## 3. Decision: hybrid

Of the three shapes considered — centralized RBAC, federated per-app RBAC, and
hybrid — this document adopts the **hybrid**:

| Layer | Owner | Contents |
|---|---|---|
| Authentication | identity | user, credentials, sessions, TOTP/WebAuthn, PAT, tokens |
| App membership + coarse roles | identity | which app a user belongs to; role *in that app* (admin/member/viewer) |
| App-declared permission catalog | identity (seeded by the app) | permission codes namespaced to the app; role → permission grants within the app |
| Resource-scoped authorization | **the app** | finance's profile owner/editor/viewer; repuestos' per-record rules |

Rationale: identity already owns the user and already lets apps declare and
assign roles (`EnsurePermissions`, `EnsureRole`, `AssignRoleToUser`, `PermCache`).
The hybrid reuses that machinery and adds exactly **one** dimension — the
application — instead of either duplicating RBAC in every app or teaching
identity about every app's resources.

---

## 4. Core concept: Application == OIDC client

One new entity, `Application`, is the scope for all of the above. It is
deliberately the **same entity as an OIDC client**: `finance`,
`repuestos-edge-insiders`, etc. are both applications and OAuth2 clients.

Consequences:

- The token's `aud` / `client_id` **is** the application scope. An access token
  minted for app B carries `aud = B`.
- `authjwt.Config` already has `Audience` (`auth/jwt`), so the issuer/verifier
  can carry and validate this without a new mechanism — it only needs to be
  *surfaced* to permission resolution (currently `Claims` carries only
  `Subject`, `UserID`, `TokenID`).
- No application identifier needs to be passed by hand if it can be derived from
  the verified token's audience.

---

## 5. Schema changes (`023_scope_rbac_to_applications.sql`)

Follows the conventions already in this repo: `uuid` PKs with `DEFAULT uuidv7()`
(migration 006 / 015), `timestamptz`, soft-delete via partial unique indexes,
indexed FK columns (migration 013), `IF NOT EXISTS` where adoption is
incremental (migration 015).

```sql
-- +goose Up

-- Applications = OIDC clients. `code` is the stable key used by EnsureRole and
-- carried as the token audience.
CREATE TABLE IF NOT EXISTS applications (
    id          uuid        PRIMARY KEY DEFAULT uuidv7(),
    code        text        NOT NULL,           -- e.g. 'finance', 'repuestos-edge-insiders'
    name        text        NOT NULL,
    description text,
    is_system   boolean     NOT NULL DEFAULT false,  -- platform/account-management scope
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    deleted_at  timestamptz,
    deleted_by  uuid
);

CREATE UNIQUE INDEX IF NOT EXISTS applications_code_active_idx
    ON applications (code) WHERE deleted_at IS NULL;

-- Scope roles and permissions to an application. Nullable for now so the
-- backfill can run first; tightened to NOT NULL afterwards (see §8).
ALTER TABLE roles       ADD COLUMN IF NOT EXISTS app_id uuid REFERENCES applications (id) ON DELETE RESTRICT;
ALTER TABLE permissions ADD COLUMN IF NOT EXISTS app_id uuid REFERENCES applications (id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS roles_app_id_idx       ON roles (app_id);
CREATE INDEX IF NOT EXISTS permissions_app_id_idx ON permissions (app_id);

-- Replace the global uniqueness with per-application uniqueness.
DROP INDEX IF EXISTS roles_code_active_idx;
CREATE UNIQUE INDEX IF NOT EXISTS roles_app_code_active_idx
    ON roles (app_id, code) WHERE deleted_at IS NULL;

ALTER TABLE permissions DROP CONSTRAINT IF EXISTS permissions_code_key;
CREATE UNIQUE INDEX IF NOT EXISTS permissions_app_code_key
    ON permissions (app_id, code);

-- Per-user membership / entitlement: "may this user use app X at all?"
-- Distinct from roles: a member with no role is still a member.
CREATE TABLE IF NOT EXISTS app_memberships (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    app_id     uuid        NOT NULL REFERENCES applications (id) ON DELETE RESTRICT,
    status     text        NOT NULL DEFAULT 'active',  -- active | suspended
    granted_by uuid        NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id)
);

CREATE INDEX IF NOT EXISTS app_memberships_app_idx  ON app_memberships (app_id);
CREATE INDEX IF NOT EXISTS app_memberships_user_idx ON app_memberships (user_id);

-- +goose Down
DROP TABLE IF EXISTS app_memberships;
DROP INDEX IF EXISTS permissions_app_code_key;
ALTER TABLE permissions ADD CONSTRAINT permissions_code_key UNIQUE (code);
DROP INDEX IF EXISTS roles_app_code_active_idx;
CREATE UNIQUE INDEX roles_code_active_idx ON roles (code) WHERE deleted_at IS NULL;
DROP INDEX IF EXISTS permissions_app_id_idx;
DROP INDEX IF EXISTS roles_app_id_idx;
ALTER TABLE permissions DROP COLUMN IF EXISTS app_id;
ALTER TABLE roles       DROP COLUMN IF EXISTS app_id;
DROP TABLE IF EXISTS applications;
```

`user_roles` and `role_permissions` need **no schema change**: a role knows its
application, so an assignment is already app-scoped by composition.

### 5.1 Platform roles vs per-app roles

The built-in `admin` / `member` roles (seeded by migration 004) are currently
global. There is a real distinction to preserve:

- **Platform roles** govern *account* concerns: create/suspend users, manage the
  identity directory. These belong to the reserved `is_system` application.
- **Per-app roles** govern a user's standing *inside* one app: finance admin,
  repuestos viewer.

finance already models this split internally (`SystemRole` vs `ProfileRole`);
this lifts the system axis to identity. Recommendation: seed
`admin`/`member` **once per application** (so `finance` has its own `admin` and
`repuestos-edge-insiders` its own) **and** keep a `system` application for
cross-app account administration. Whether the platform admin is expressed as a
`system`-app role or a `roles.app_id IS NULL` row is an open question (§10).

---

## 6. The boundary rule

> **identity scopes authorization to an *application*, never to an arbitrary
> resource.**

Resource-level ACLs stay in the owning app:

- finance's `domain/authz` `ProfileRole` (`owner` / `editor` / `viewer` per
  profile, from `owner_user_id` + `profile_grants`) is a resource ACL. identity
  must never learn what a "profile" is.
- repuestos' per-record and business rules stay in repuestos.

This is the natural continuation of finance's existing design: `identityrole`
maps an identity role → `SystemRole`, and profile roles are layered locally.
App-scoping only makes the identity half correct under a shared database.

---

## 7. Port and API changes

All of these are **breaking** to the ports (see §10 on versioning). Direction:
add the application parameter; keep the call shape otherwise.

| Current | App-scoped |
|---|---|
| `Role{ID, Code, Name, Description}` | `Role` gains `AppID` |
| `CreateRole(ctx, Role)` | unchanged (AppID inside `Role`) |
| `GetRoleByCode(ctx, code)` | `GetRoleByCode(ctx, appID, code)` |
| `ListRoles(ctx)` | `ListRoles(ctx, appID)` |
| `ListRolesForUser(ctx, userID)` | `ListRolesForUser(ctx, userID, appID)` (empty = all apps, for admin views) |
| `GetPermissionByCode(ctx, code)` | `GetPermissionByCode(ctx, appID, code)` |
| `ListPermissions(ctx)` | `ListPermissions(ctx, appID)` |
| `GetPermissionsForUser(ctx, userID)` | `GetPermissionsForUser(ctx, userID, appID)` |
| `PermCachePort.{Set,Get,Invalidate}(userID)` | key becomes `(userID, appID)` |
| `app.EnsurePermissions(defs)` | `app.EnsurePermissions(ctx, appID, defs)` |
| `app.EnsureRole(code, …)` | `app.EnsureRole(ctx, appID, code, …)` |
| `app.GetUserPermissions(userID)` | `app.GetUserPermissions(ctx, userID, appID)` |
| `app.AssignRoleToUser(userID, roleID, …)` | unchanged (role carries its app); validate role.AppID on assign |
| — | new: `app.IsMember(ctx, userID, appID)`, `app.ListMemberships(ctx, userID)`, `app.GrantMembership(...)` |

`Claims` gains the verified audience so an app can resolve its own scope from the
token rather than trusting a caller-supplied parameter:

```go
type Claims struct {
    Subject string
    UserID  string
    TokenID string
    AppID   string // verified aud → application scope
}
```

**Never embed the permission set in the token.** Keep `sub` + `aud` (+ `TokenID`)
and resolve permissions server-side through identity (`PermCache`). Embedding
per-app permissions would bloat the JWT, go stale, and re-open the revocation
lag already documented in the README's known limitations.

---

## 8. Migration and backfill

Each app currently owns a **separate** identity database, so the backfill is
per-database and unambiguous:

1. Insert the app's `applications` row (`finance`, `repuestos-edge-insiders`,
   plus one `is_system` application).
2. Backfill every existing `roles` / `permissions` row to that app's id
   (single-app database → single app id).
3. Seed the per-app `admin` / `member` roles for each app.
4. Tighten `roles.app_id` / `permissions.app_id` to `NOT NULL` once no nulls
   remain.

Then converge the module version: finance is on `identity v1.11.0`, repuestos on
`v0.7.0`. App-scoped RBAC should land alongside that convergence, not before it.

---

## 9. Relationship to the OIDC / network phase

- `Application` is the OIDC **client**; `aud` is the scope. This document defines
  the authorization model the network phase will rely on.
- The network phase itself (identity becoming an OIDC **provider**) is not
  decided here. Per spec §10: *do not hand-roll the protocol* — either embed a
  proven provider library (fosite / `zitadel/oidc`) in a thin `identityd`, or
  delegate to an external IdP, and have apps verify tokens **locally via JWKS**.
- Note the prerequisite this shares with the network phase: OIDC verification
  requires **asymmetric signing keys + a JWKS endpoint**. Today `authjwt` is
  symmetric (`JWT_ACCESS_SECRET`), so clients that must verify without being able
  to mint need a keypair and rotation. That change is required for both halves.

---

## 10. Phasing and open questions

**Phasing**

- **P0** — `applications` table + `app_id` columns + backfill (module-internal,
  migration only).
- **P1** — app-scoped ports and `app.*` methods; `PermCache` key becomes
  `(userID, appID)`; wire audience into `Claims`. Tests: cross-app isolation
  (a role in app A yields no permission in app B).
- **P2** — adopt in finance (`app_id = finance`) and repuestos
  (`app_id = repuestos-edge-insiders`); converge module versions.
- **P3** — memberships / entitlements and `IsMember`-gated app entry.
- **P4** (separate) — OIDC provider / deployment, per spec §10.

**Open questions**

1. Platform admin: a `system` application's role, or `roles.app_id IS NULL`
   meaning "platform"? (Recommend the explicit `system` application.)
2. Does `app_memberships` also carry plan/feature entitlements, or stay a pure
   membership gate with entitlements resolved per-app?
3. `PermCache` keying: composite `(userID, appID)` vs per-app cache namespaces.
4. Versioning: this changes multiple ports, so is it `identity v2`, or does it
   land while ports are still `v0.x` moving?
5. Who assigns per-app roles — each app's own admin UI, or a central identity
   admin that is application-aware?
6. Does an app resolve permissions per request from identity, or receive a
   scoped grant at token time? (Recommend server-side resolve; never embed.)
