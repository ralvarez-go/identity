---
status: draft
project: identity
date: 2026-10-10
related: [reviews/2026-10-10-contract-first-vs-in-process.md, designs/2026-10-10-app-scoped-rbac-hybrid.md, designs/2026-06-19-identity-architecture-spec.md]
---

# identity proto module sketch: public + internal (2026-10-10)

Status: **sketch** — a design artifact, not committed proto.

Purpose: define the **network contract** for identity for when the service phase
lands (SSO / OIDC / `identityd`), **without changing the in-process library**.

Related: [`2026-10-10-contract-first-vs-in-process.md`](../reviews/2026-10-10-contract-first-vs-in-process.md),
[`2026-10-10-app-scoped-rbac-hybrid.md`](2026-10-10-app-scoped-rbac-hybrid.md),
and spec §10 ("The optional network phase").

---

## Principles

1. **The library stays the implementation.** The proto is the wire contract
   only. Per spec §10: *"never let proto-generated structs be your domain
   model"* — rich types and typed errors stay in Go; proto carries wire types.
2. **Two services, one context.**
   - `IdentityService` — public, called by end-user clients.
   - `InternalIdentityService` — service-to-service only, never publicly exposed.
3. **App-scoped.** Role/permission RPCs carry the application (or derive it from
   the token audience). Roles and permissions are unique per `(app_id, code)` —
   see the app-scoped RBAC doc.
4. **Generated for both languages**: Go (Connect handler + client) and TS
   (`protoc-gen-es`), from one contract.
5. **In-process ↔ network swap behind one interface.** Apps keep calling the
   same `identityapp.Service`; only the wiring changes (spec §10).

---

## Module layout

```
proto/identity/v1/
  common.proto              # timestamps, pagination, error detail (or a shared module)
  identity.proto            # IdentityService (public)
  internal_identity.proto   # InternalIdentityService (service-to-service)
  session.proto             # sessions / token lifecycle (may fold into identity.proto)
  rbac.proto                # roles / permissions (app-scoped)
  pat.proto                 # personal access tokens
buf.yaml                    # v2, STANDARD lint, FILE breaking, deps protovalidate
buf.gen.yaml                # pinned local plugins: go, connect-go, es
buf.lock
gen/go/                     # own go.mod; connect handlers + client (v1connect)
gen/ts/                     # npm package @ralvarezdev/proto-identity-ts
```

---

## `IdentityService` (public)

Grouped from the current `app.App` surface:

| Group | RPCs |
|---|---|
| Registration / verification | `Register`, `VerifyEmail`, `ResendVerification` |
| Session | `LogIn`, `CompleteTwoFA`, `RefreshToken`, `LogOut`, `LogoutAll`, `LogoutOthers`, `ListSessions`, `RevokeSession` |
| Account changes | `UpdateUserName`, `ChangePassword`, `RequestEmailChange`, `ConfirmEmailChange`, `RequestPasswordReset`, `ResetPassword`, `DeleteAccount`, `SuspendAccount`, `ReactivateAccount` |
| Two-factor | `GetTwoFAStatus`, `GenerateTOTP`, `EnableTOTP`, `DisableTOTP` |
| WebAuthn | `BeginWebAuthnRegistration`, `FinishWebAuthnRegistration`, `BeginWebAuthnLogin`, `FinishWebAuthnLogin`, `ListWebAuthnCredentials`, `DeleteWebAuthnCredential` |
| Personal access tokens | `CreatePAT`, `ListPATs`, `RevokePAT` |
| Roles (read) | `ListUserRoles`, `ListRoles`, `ListPermissions`, `ListRolePermissions` |

## `InternalIdentityService` (service-to-service)

| Group | RPCs |
|---|---|
| Token / permission checks | `ValidateAccessToken(raw) → Claims`, `GetUserPermissions(user_id, app)`, `HasPermission(user_id, app, action)` |
| Users | `CreateUser`, `DeleteUser`, `GetUserProfile`, `GetUsersByIDs` |
| RBAC admin | `UpsertRole`, `UpdateRole`, `DeleteRole`, `UpsertPermission`, `UpdatePermission`, `DeletePermission`, `AssignRoleToUser`, `RemoveRoleFromUser`, `SetRolePermission`, `RemoveRolePermission` |
| Catalog seeding | `EnsurePermissions(app, defs)`, `EnsureRole(app, code, …)` |

`ValidateAccessToken` + `HasPermission` are the reason this surface exists: other
services verify a token and check authority **without re-deriving identity's
model**, which is exactly the gap the active platform has today.

---

## Auth model per procedure

- **Public RPCs** carry a required token type per procedure — the archive's
  `Interceptions` map pattern:
  - `nil` (unauthenticated): `Register`, `LogIn`, `CompleteTwoFA`,
    `RequestPasswordReset`, `ResetPassword`, `VerifyEmail`, `ResendVerification`,
    `BeginWebAuthnLogin`, `FinishWebAuthnLogin`.
  - `access`: the remainder (account changes, 2FA, PATs, roles).
  - `refresh`: `RefreshToken`.
- **Internal RPCs** authenticate service-to-service (mTLS or a service token),
  not a user bearer.

## App scoping

Permission/role RPCs take an `app` field, or derive it from the verified token's
audience. This mirrors the app-scoped RBAC model: role/permission codes are
unique per application, and `GetUserPermissions(user, app)` returns only that
app's set.

---

## Code generation

`buf.gen.yaml` (v2, managed mode), with **pinned local plugins** (avoid the
archive's unpinned `@latest`):

- `protoc-gen-go` → `gen/go`
- `protoc-gen-connect-go` (`connectrpc.com/connect/cmd/protoc-gen-connect-go`,
  `simple`) → `gen/go`
- `protoc-gen-es` (`target=ts`) → `gen/ts`

Managed overrides set `go_package` to
`github.com/ralvarezdev/proto-identity/gen/go/...` and disable the override for
`buf.build/bufbuild/protovalidate`. Requests validate with `protovalidate`.

---

## The one-line swap (spec §10)

```go
// in-process:
var idApp identityapp.Service = identityapp.NewFromDeps(app.Deps{ /* … */ })

// networked (later) — same interface, different implementation:
var idApp identityapp.Service = identityclient.New(connectClient)

// app logic is byte-for-byte identical
```

---

## Non-goals

- **Not** the OIDC provider protocol. Per spec §10, delegate that to fosite or an
  external IdP; identity stays thin (User model + account-linking).
- **Not** a repo split: the proto module may be published separately, but the
  `identity` library stays one whole module.

---

## Open questions

1. Package namespace: `ralvarezdev.identity.v1` versus `identity.v1`.
2. Proto module in the `identity` repo versus its own published module
   (recommend its own; library stays whole).
3. Shared `common.proto` module versus `google.type` / `googleapis`.
4. ConnectRPC (serves gRPC + gRPC-Web + HTTP/JSON) versus gRPC-only for the
   internal surface.
5. Where the `Interceptions` map lives: generated next to the proto (archive
   pattern) or hand-maintained in `identity`.
