---
status: active
project: identity
date: 2026-06-19
related: [designs/2026-07-04-webauthn-extension.md]
---

# `identity` — Architecture & Build Specification

> This document is self-contained. It assumes no prior context. Anyone (human or
> agent) should be able to build the `identity` module from this alone.

---

## 1. What this is and why it exists

`identity` is a **reusable Go module** owning a single bounded context: **who a
user is and how they prove it** — user accounts, authentication, sessions, and
(later) external login. It is imported by several independent applications
(e.g. a personal money-management app and a store inventory/sales app) so that auth and
user logic is written **once** and reused, instead of being rebuilt in every app.

It is **a library first, not a service.** The apps import it and call Go
functions in-process. There is no network, no separate deployment, and no proto
in the initial build. The architecture is deliberately drawn so that any domain
inside it *can later* become a networked ConnectRPC service by swapping one wiring
line — but that step is optional and is not built until a concrete reason exists
(see §10).

### Core principles (these govern every decision below)

1. **Code reuse is a packaging problem, not a topology problem.** Reuse is solved
   by a shared module, not by microservices.
2. **Ports and adapters (hexagonal).** Each domain exposes narrow Go interfaces
   (ports). Infrastructure (Postgres, JWT, RPC) lives in adapter subpackages that
   *implement* those ports. The domain depends on nothing concrete.
3. **Vertical slices.** Each domain (`user`, `auth`) is self-contained: domain
   logic + ports + adapters + (later) proto, held together in one folder, so
   extracting it to its own repo is a folder move, not a refactor.
4. **The domain imports no infrastructure.** Domain `.go` files import no driver,
   no crypto library, and **no generated proto code** — ever. Dependency direction
   is always `adapter → domain`, never the reverse.
5. **Coarse, serializable boundaries.** Ports are organised around whole
   capabilities (`Authenticate`, `CreateUser`), speak in plain data, and never pass
   live DB handles, channels, or callbacks across themselves. This keeps them
   network-ready for free.
6. **Each app reaches identity data only through identity's interface — never the
   tables.** This is the boundary that erodes fastest; it is enforced at the
   database level (§8), not by discipline alone.

---

## 2. Naming rules (already decided — do not change)

- Repo/module is named **`identity`** — bare, no prefix.
- **No `go-` prefix.** That prefix is only for Go *client libraries* wrapping an
  external product (e.g. `go-redis`). This module *is* the thing, so the prefix
  would be misleading noise.
- **No `ddd-` / `hexagonal-` / methodology prefix.** A name states what the code
  *is* (its domain), never how it was *built*.
- Module path: `github.com/ralvarezdev/identity`.
- Sub-import examples: `github.com/ralvarezdev/identity/user`,
  `github.com/ralvarezdev/identity/auth`.

---

## 3. Decisions settled in design review

These were resolved during design and are binding for the build:

1. **`email` is a separate repo**, `github.com/ralvarezdev/email` — not a slice
   inside `identity`. Email delivery is not a domain; it is a mechanism (`Message`
   + `Mailer`) that apps need independently of identity. Identity *consumes* it as
   an external dependency. See §5.
2. **`auth → user` coupling goes through a consumer-declared port.** `auth` does
   **not** import the `user` package. `auth` declares its own minimal `UserLookup`
   port speaking its own value object (`UserIdentity`); the wiring layer adapts
   `user.UserService` to it (anti-corruption layer). See §4 / §7.
3. **Token issuance/validation is an adapter behind a port.** Not just persistence
   (`TokenStore`) — the *mechanism* (`TokenIssuer`) is infrastructure too. The
   domain knows only the interfaces. See §4.
4. **Access + refresh token strategy — both persisted.** Access = JWT, short TTL,
   stored and checked on every request to allow per-token revocation
   (`IsAccessTokenActive`). Refresh = opaque, long TTL, rotated on use. Both are
   stored as SHA-256 hashes, never raw. The JWT signature validates freshness; the
   DB lookup validates revocation. See §4.
5. **Password hashing is an adapter behind a `PasswordHasher` port.** bcrypt/argon2
   is an infrastructure detail. See §4.
6. **Cross-domain use cases live in an `app/` application-service layer** inside
   identity. Single-domain operations stay in their domain service. See §6.
7. **Table isolation is enforced by two Postgres roles + two connection pools**,
   not convention. See §8.
8. **TOTP/2FA is built in the initial library phase**, not deferred. It includes
   TOTP secret generation, enable/disable with password confirmation, backup codes,
   and a pre-auth token flow (short-lived cache token bridging credential verification
   to second-factor completion). See §5.
9. **RBAC (roles + permissions) is a first-class part of the `auth` domain.**
   `Role` and `Permission` entities, `RBACStore` port, `PermCachePort` (fast cache
   for hot-path permission checks), and full role/permission management surface live
   in `auth`. Permission checks are enforcement-point concerns for the consuming app
   (middleware); identity owns the data and the management API. See §5.
10. **OTT, BackupCode, and PreAuth are separate driven ports** in `auth` — not
    folded into `TokenStore`. Each has a distinct lifecycle and storage backend:
    OTTs and backup codes go to Postgres; pre-auth tokens go to a fast cache
    (Valkey/Redis). See §4.
11. **WebAuthn/passkeys is a `Service`-level mechanism, not an `app/`-level
    use case** — unlike TOTP. `CredentialStore` and `WebAuthnPort` are ports
    on `auth.Service` directly (like `AccessTokenStore`/`TokenIssuer`),
    because credential storage and login-by-identifier both stay entirely
    inside `auth`'s existing tools (`lookup`, `IssueTokenPair`) with no
    persistence in the `user` domain. Only registration's display name (the
    account's email) crosses into `user`, so `app/webauthn.go` stays a thin
    wrapper that fetches it before delegating. See
    [2026-07-04-webauthn-extension.md](2026-07-04-webauthn-extension.md).

---

## 4. Repository layout

Proto and generated code live **inside each domain slice** (per-domain proto),
not in a central `proto/` directory — this keeps each slice fully self-contained
for clean extraction. Proto/gen do **not** exist in the initial library build;
they appear only when a domain is promoted to a networked service (§10). They are
shown here so the target shape is clear.

```
github.com/ralvarezdev/identity/
├── go.mod                      // module github.com/ralvarezdev/identity
│                               //   requires github.com/ralvarezdev/email
├── README.md                   // states: ports-and-adapters, the §1 principles
│
├── user/                       // ── DOMAIN SLICE: user accounts ──
│   ├── user.go                 // User entity, Email VO, UserStatus VO, rules, errors
│   ├── service.go              // UserService interface  (full account lifecycle, §5)
│   ├── store.go                // UserStore interface    (driven port, no impl)
│   ├── postgres/
│   │   └── store.go            // adapter: implements user.UserStore
│   ├── proto/v1/               // (network phase only) user.proto
│   ├── gen/v1/                 // (network phase only) buf output, committed
│   └── transport/
│       └── connect.go          // (network phase only) inbound adapter: proto↔domain
│
├── auth/                       // ── DOMAIN SLICE: authentication + authorization ──
│   ├── auth.go                 // AccessToken, RefreshToken, Session, TokenPair, Claims,
│   │                           //   UserIdentity, OneTimeToken, BackupCode, TOTPSetup,
│   │                           //   Role, Permission, password policy, typed errors
│   ├── service.go              // Authenticator interface (login/refresh/logout/sessions/2FA)
│   ├── rbac.go                 // RoleStore, UserRoleStore, PermissionStore, PermCachePort
│   ├── store.go                // AccessTokenStore, RefreshTokenStore interfaces
│   ├── ott.go                  // OTTStore interface        (driven port — OTTs)
│   ├── backup.go               // BackupCodeStore interface (driven port — TOTP recovery)
│   ├── preauth.go              // PreAuthStore interface    (driven port — 2FA pending, cache)
│   ├── token.go                // TokenIssuer interface     (driven port)
│   ├── hash.go                 // PasswordHasher interface  (driven port)
│   ├── lookup.go               // UserLookup interface      (driven port, consumer-declared)
│   ├── throttle.go             // AttemptLimiter interface  (driven port — lockout)
│   ├── webauthn.go             // Credential, RegistrationCeremony, LoginCeremony,
│   │                           //   CredentialStore + WebAuthnPort interfaces (built now)
│   ├── jwt/
│   │   └── issuer.go           // adapter: auth.TokenIssuer — JWT sign + verify
│   ├── password/
│   │   └── hasher.go           // adapter: auth.PasswordHasher — bcrypt (NeedsRehash)
│   ├── totp/
│   │   └── totp.go             // adapter: TOTP key generation + code validation (built now)
│   ├── webauthn/
│   │   └── adapter.go          // adapter: auth.WebAuthnPort — github.com/go-webauthn/webauthn (built now)
│   ├── oauth/
│   │   └── oidc.go             // adapter: external login (Google/GitHub) — build when wanted
│   ├── postgres/
│   │   └── store.go            // adapter: all Postgres-backed ports in one type
│   │                           //   (AccessTokenStore, RefreshTokenStore, OTTStore,
│   │                           //    BackupCodeStore, RoleStore, UserRoleStore, PermissionStore,
│   │                           //    CredentialStore)
│   ├── cache/
│   │   ├── perm.go             // adapter: PermCachePort  (Valkey/Redis)
│   │   └── preauth.go          // adapter: PreAuthStore   (Valkey/Redis — short-lived)
│   ├── proto/v1/               // (network phase only)
│   ├── gen/v1/                 // (network phase only)
│   └── transport/
│       └── connect.go          // (network phase only)
│
├── app/                        // ── APPLICATION SERVICES: cross-domain use cases ──
│   ├── registration.go         // Register, VerifyEmail, ResendVerification
│   ├── authentication.go       // Login, CompleteTwoFA, RefreshToken,
│   │                           //   Logout, LogoutAll, ListSessions, RevokeSession
│   ├── recovery.go             // RequestPasswordReset, ResetPassword
│   ├── account.go              // ChangePassword, ChangeEmail, Suspend/Reactivate, Delete
│   ├── totp.go                 // GenerateTOTP, EnableTOTP, DisableTOTP, GetTwoFAStatus
│   ├── rbac.go                 // CreateRole, UpdateRole, DeleteRole, AssignRole, RemoveRole,
│   │                           //   ListRoles, ListPermissions, SetRolePermission, etc.
│   └── admin.go                // EnsureAdmin (seed bootstrap — idempotent)
│
├── shared/proto/v1/            // (network phase only) shared proto types: timestamps, errors
│
├── internal/                   // the WALL: importing apps physically cannot reach this
│   └── ...                     // wiring helpers / ACL adapters you don't expose
│
├── buf.work.yaml               // (network phase only)
├── buf.gen.yaml                // (network phase only)
│
└── cmd/
    └── identityd/
        └── main.go             // (network phase only) one binary, mounts all services
```

### Layout rules

- **Domain files (`user.go`, `auth.go`) import no infrastructure and no `gen/`.**
  Co-locating proto in the slice is physical only; the import boundary is unchanged.
- **Adapters live in subpackages** (`user/postgres/`, `auth/jwt/`, `auth/password/`).
  Only wiring code imports them.
- **Do NOT create a single flat `domain` god-package.** `user` and `auth` stay
  separate, each with a small surface.
- **`auth` never imports `user`.** The seam is `auth.UserLookup` (§7).
- **`internal/`** is the only hard wall a separate repo gives you. Put the ACL
  adapters and anything apps must not import there.

### The `auth` ports (the heart of decisions §3.3–§3.10)

```go
// auth/store.go

// AccessTokenStore persists issued access tokens for revocation checks.
// The token value is never stored; only a hash is persisted.
// One active refresh token represents one session.
type AccessTokenStore interface {
    Save(ctx context.Context, t AccessToken) error
    IsActive(ctx context.Context, id string) (bool, error)
    Revoke(ctx context.Context, id string) error
    RevokeAllForUser(ctx context.Context, userID string) error
}

// RefreshTokenStore persists refresh tokens and drives session management.
type RefreshTokenStore interface {
    Save(ctx context.Context, t RefreshToken) error
    FindByHash(ctx context.Context, hash string) (RefreshToken, error)
    Revoke(ctx context.Context, id string) error
    RevokeAllForUser(ctx context.Context, userID string) error
    ListSessionsByUser(ctx context.Context, userID string) ([]Session, error)
    // Rotate atomically revokes the token matching oldHash and persists newToken.
    // Returns ErrTokenReuse when oldHash is already revoked — the caller must
    // then call RevokeAllForUser to invalidate the whole rotation family.
    Rotate(ctx context.Context, oldHash string, newToken RefreshToken) error
}

// auth/ott.go

type OTTKind string

const (
    OTTEmailVerification OTTKind = "email_verification"
    OTTPasswordReset     OTTKind = "password_reset"
)

// OTTStore persists single-use tokens for email verification and password reset.
type OTTStore interface {
    Create(ctx context.Context, t OneTimeToken) error
    FindByHash(ctx context.Context, hash string, kind OTTKind) (OneTimeToken, error)
    MarkUsed(ctx context.Context, id string) error
}

// auth/backup.go

// BackupCodeStore persists hashed TOTP recovery codes.
type BackupCodeStore interface {
    Create(ctx context.Context, userID string, hashes []string) error
    FindByHash(ctx context.Context, userID, hash string) (BackupCode, error)
    MarkUsed(ctx context.Context, id string) error
    DeleteAllForUser(ctx context.Context, userID string) error
}

// auth/preauth.go

// PreAuthStore holds short-lived tokens that bridge credential verification to
// second-factor completion. Backed by a fast cache, not Postgres.
type PreAuthStore interface {
    Set(ctx context.Context, token string, userID string, ttl time.Duration) error
    Get(ctx context.Context, token string) (userID string, ok bool, err error)
    Delete(ctx context.Context, token string) error
}

// auth/rbac.go
//
// RBACStore covers three focused capabilities. In implementations these may be
// three separate types satisfying three separate interfaces — go-architect §4
// recommends 1–3 methods per interface. They are shown together here to document
// the full surface; wire them separately in constructors.

type RoleStore interface {
    CreateRole(ctx context.Context, r Role) (Role, error)
    GetRoleByID(ctx context.Context, id string) (Role, error)
    GetRoleByCode(ctx context.Context, code string) (Role, error)
    ListRoles(ctx context.Context) ([]Role, error)
    UpdateRole(ctx context.Context, r Role) (Role, error)
    DeleteRole(ctx context.Context, id string, deletedBy string) error
}

type UserRoleStore interface {
    AssignRoleToUser(ctx context.Context, userID, roleID string, grantedBy string) error
    RemoveRoleFromUser(ctx context.Context, userID, roleID string) error
    ListRolesForUser(ctx context.Context, userID string) ([]Role, error)
}

type PermissionStore interface {
    ListPermissions(ctx context.Context) ([]Permission, error)
    ListPermissionsForRole(ctx context.Context, roleID string) ([]Permission, error)
    GetPermissionsForUser(ctx context.Context, userID string) ([]string, error)
    SetRolePermission(ctx context.Context, roleID, permID string) error
    RemoveRolePermission(ctx context.Context, roleID, permID string) error
}

// PermCachePort caches a user's resolved permission set on the hot path.
// Invalidated whenever a role or permission assignment changes for that user.
type PermCachePort interface {
    Set(ctx context.Context, userID string, perms []string, ttl time.Duration) error
    Get(ctx context.Context, userID string) (perms []string, ok bool, err error)
    Invalidate(ctx context.Context, userID string) error
}

// auth/token.go

// TokenIssuer issues and validates tokens. The mechanism (signing algorithm,
// format, storage strategy) is entirely an adapter concern — the port is agnostic.
type TokenIssuer interface {
    IssueAccess(ctx context.Context, subject string, claims Claims) (AccessToken, error)
    IssueRefresh(ctx context.Context, userID string) (RefreshToken, error)
    ValidateAccess(ctx context.Context, raw string) (Claims, error)
}

// auth/hash.go

// PasswordHasher hashes and verifies passwords. NeedsRehash signals that a
// stored hash should be upgraded on next successful login (e.g. cost increase).
type PasswordHasher interface {
    Hash(plain string) (string, error)
    Verify(plain, hash string) error
    NeedsRehash(hash string) bool
}

// auth/lookup.go

// UserLookup is declared by auth (the consumer) and implemented by an ACL
// adapter in internal/ that wraps user.UserService. auth never imports user.
type UserLookup interface {
    FindByEmail(ctx context.Context, email string) (UserIdentity, error)
    FindByID(ctx context.Context, id string) (UserIdentity, error)
}

// auth/throttle.go

// AttemptLimiter counts failed credential attempts per key and enforces lockout.
type AttemptLimiter interface {
    Check(ctx context.Context, key string) error
    RecordFailure(ctx context.Context, key string) error
    Reset(ctx context.Context, key string) error
}

// auth/auth.go — value objects and entities

// UserIdentity is auth's own value object — NOT user.User.
type UserIdentity struct {
    ID           string
    PasswordHash string
    TOTPSecret   string
    TOTPEnabled  bool
    Verified     bool
    Disabled     bool
}

// Claims carries the subject and any domain assertions extracted from a valid token.
// Adapters map their internal representation (JWT payload, DB row, etc.) to this type.
type Claims struct {
    Subject string
    UserID  string
}

// AccessToken represents one issued access credential.
// ID is the unique identifier used for revocation lookups.
// Hash is the SHA-256 of the raw credential — the raw value is never persisted.
type AccessToken struct {
    ID        string
    UserID    string
    Hash      string
    ExpiresAt time.Time
    RevokedAt *time.Time
}

// RefreshToken represents one session. RotatedFromID tracks the lineage for
// reuse detection — when a token is rotated, the new one records the old ID.
type RefreshToken struct {
    ID            string
    UserID        string
    RotatedFromID *string
    Hash          string
    ExpiresAt     time.Time
    RevokedAt     *time.Time
}

// Session is the safe, user-facing view of an active RefreshToken.
type Session struct {
    ID         string
    UserAgent  string
    IP         string
    CreatedAt  time.Time
    LastUsedAt time.Time
    Current    bool
}

// TokenPair holds the raw access and refresh credentials returned to a client.
type TokenPair struct {
    Access  string
    Refresh string
}

type (
    OneTimeToken struct {
        ID        string
        UserID    string
        Kind      OTTKind
        Hash      string
        ExpiresAt time.Time
        UsedAt    *time.Time
    }

    BackupCode struct {
        ID     string
        UserID string
        Hash   string
        UsedAt *time.Time
    }

    TOTPSetup struct {
        Secret      string
        QRURL       string
        BackupCodes []string
    }

    Role struct {
        ID          string
        Code        string
        Name        string
        Description *string
    }

    Permission struct {
        ID          string
        Code        string
        Description *string
    }
)
```

---

## 5. The domains in detail

### `user`

<!-- diagram: docs/diagrams/user-lifecycle.mmd -->
```mermaid
stateDiagram-v2
    [*] --> pending: Register / CreateUser
    pending --> active: verify the email / EnsureAdmin
    active --> suspended: SuspendAccount (reason, optional end)
    suspended --> active: Reactivate / ReactivateExpired
    active --> deleted: DeleteAccount (PII erased)
    suspended --> deleted: DeleteAccount
    pending --> deleted: DeleteAccount
    deleted --> [*]
    note right of suspended
        A suspension with an end lifts at the account's
        next sign-in or refresh; ReactivateExpired is the
        sweep for the accounts nobody signs in to.
    end note
```
<!-- /diagram -->
- `User` entity; `Email` value object that validates itself (never pass raw
  strings around as emails).
- `UserStore` port — persistence; `postgres/` implements it.
- Owns the `users` table. No other app touches that table directly (§8).
- **Account lifecycle** is a first-class `UserStatus` value object
  (`pending → active → suspended → deleted`), not a scatter of booleans. State
  transitions are domain methods that enforce the legal moves.
- `UserService` port — the complete account-management surface:

  | Capability | Method | Notes |
  |---|---|---|
  | Create account | `Create` | status `pending` until verified |
  | Fetch | `GetByID`, `GetByEmail` | |
  | Email verification | `MarkVerified` | `pending → active` |
  | Change password | `SetPasswordHash` | hash supplied by `auth` (user never hashes) |
  | Change email | `RequestEmailChange`, `ConfirmEmailChange` | new email re-enters verification |
  | Update profile | `UpdateProfile` | name/locale/etc. — non-credential fields |
  | Suspend / reactivate | `Suspend`, `Reactivate` | `active ↔ suspended`; blocks login |
  | Delete account | `Delete` | soft delete + PII scrub; status `deleted`, GDPR-erasable |

  Password *hashing* belongs to `auth` (the `PasswordHasher` port); `user` stores
  the resulting hash and never imports a crypto library.

### `auth`

<!-- diagram: docs/diagrams/refresh-token-state.mmd -->
```mermaid
stateDiagram-v2
    [*] --> active: IssueTokenPair
    active --> rotated: Refresh (a new pair is issued)
    rotated --> rotated: presented again inside RefreshReuseGrace
    note right of rotated
        Inside the grace window the answer is ErrTokenRotated,
        the usual cause being two tabs refreshing at once.
    end note
    rotated --> revoked: presented again after the grace
    revoked --> [*]: ErrTokenReuse, every session of the user revoked
    active --> revoked: sign-out, suspension, membership or scope change
```
<!-- /diagram -->
Owns authentication, session lifecycle, TOTP/2FA, and RBAC. Holds all driven
ports listed in §4: `AccessTokenStore`, `RefreshTokenStore`, `OTTStore`,
`BackupCodeStore`, `PreAuthStore`, `RoleStore`, `UserRoleStore`, `PermissionStore`,
`PermCachePort`, `TokenIssuer`, `PasswordHasher`, `UserLookup`, `AttemptLimiter`.

**Token strategy — both access and refresh persisted (decision §3.4):**
- Access token = signed JWT (short TTL). Stored as SHA-256 hash. `ValidateAccess`
  checks the JWT signature *and* `IsAccessActive` so individual tokens are revocable
  mid-TTL. DB hit on every authenticated request — acceptable for this security model.
- Refresh token = opaque random string (long TTL). Stored as SHA-256 hash. Rotated
  on every use (`RotateRefresh`). Presenting an already-revoked token (`ErrTokenReuse`)
  triggers full revocation via `RotatedFromID` lineage — defense against token theft.

**Session management** (one refresh token = one session):
- `Logout` — revoke current access + refresh tokens.
- `LogoutAll` — revoke all access + refresh tokens for the user ("sign out everywhere").
- `ListSessions` — `ListSessionsByUser`, returning safe `Session` view (IP, device,
  last-used) for the user's session management UI.
- `RevokeSession(id)` — remote logout of a specific device.

**TOTP / 2FA (built in initial phase — decision §3.8):**
- `GenerateTOTP` — generates a TOTP key + 10 backup codes. Secret stored (not enabled)
  until confirmed with a valid code. Backup codes stored as SHA-256 hashes.
- `EnableTOTP(code)` — validates the first code, activates 2FA.
- `DisableTOTPFresh(claims)` — authorizes with a fresh session (`auth_time` within
  `Config.FreshSessionAge`) and clears secret + codes; `DisableTOTP(password)` is the
  deprecated password-taking form.
- Login with TOTP enabled → issues a short-lived `PreAuthToken` stored in `PreAuthStore`
  (Valkey/Redis) → user submits TOTP code or backup code via `CompleteTwoFA` →
  `PreAuthToken` consumed, real token pair issued.
- Backup codes are single-use; `MarkUsed` prevents replay.

**RBAC (decision §3.9):**
- `Role` and `Permission` entities with code-based lookup (e.g. `"admin"`, `"seller"`).
- Full management surface in `RBACStore`: create/update/soft-delete roles; assign/remove
  roles from users; grant/revoke permissions on roles.
- `GetPermissionsForUser` — resolves the full permission set for a user via role
  memberships. Result cached in `PermCachePort` (Valkey) and invalidated on any
  role/permission change affecting that user.
- Permission *enforcement* belongs to the consuming app's middleware (not identity).
  Identity owns the data; the app checks `perms` from `GetUserPermissions`.
- `EnsureAdmin` (in `app/admin.go`) — idempotent seed: creates the admin user and
  assigns the `admin` role on first boot. Skips silently if already exists.

**Brute-force lockout:** `AttemptLimiter` gates `Login` — N failures per identity
within a window returns `ErrLockedOut`; success resets the counter.

**Password policy** (minimum length, complexity rules) is a domain rule in `auth.go`,
enforced on register / change-password / reset. `NeedsRehash` allows silent cost-factor
upgrades on next successful login.

**Typed errors** (all wrap a domain base for HTTP mapping):
`ErrInvalidCredentials`, `ErrTokenExpired`, `ErrTokenRevoked`, `ErrTokenInvalid`,
`ErrTokenUsed`, `ErrTokenReuse`, `ErrLockedOut`, `ErrUserInactive`, `ErrNotFound`,
`ErrEmailTaken`, `ErrRoleNotFound`, `ErrRoleCodeTaken`, `ErrTOTPInvalid`,
`ErrTOTPAlreadyEnabled`, `ErrTOTPNotEnabled`, `ErrBackupCodeInvalid`.

`oauth/` (OIDC) added when external login is wanted — pure addition behind `Authenticator`.
Never hand-roll OAuth2/OIDC token validation.

### `email` (external module — `github.com/ralvarezdev/email`)
- Lives in its **own repo**, not inside identity (decision §3.1).
- `Mailer` port + `Message` / `Address` types; `smtp/` adapter sends.
- **Owns delivery only — knows nothing about users.** Identity's `app/` layer
  composes the verification/reset `Message` (it knows users and templates) and
  calls `mailer.Send`; `email` just puts bytes on the wire.
- Identity's `go.mod` requires it; the `app/` layer consumes `email.Mailer`.

---

## 6. The `app/` application-service layer

`app/` is the **use-case layer**: it orchestrates across `user`, `auth`, and
`email.Mailer` to fulfil complete flows, but contains **no business rules** — the
rules live in the domains; `app/` only sequences them.

- **Single-domain operations stay in their domain service.**
  `user.UserService.Create(...)`, `auth.Authenticator.Login(...)`.
- **Cross-domain flows live in `app/`**, grouped by file:

  `registration.go`
  - `Register` → create user (`user`) + issue verification token (`auth`) + send
    verification email (`email`).
  - `VerifyEmail` → validate token (`auth`) + `MarkVerified` (`user`).
  - `ResendVerification` → re-issue token + email (rate-limited).

  `authentication.go`
  - `Login` → lockout check + look up user + reject disabled/unverified + verify
    password + if TOTP enabled: issue `PreAuthToken` (→ `CompleteTwoFA`); else
    issue token pair. On success: reset lockout counter.
  - `CompleteTwoFA` → validate `PreAuthToken` + validate TOTP code or backup code
    → consume pre-auth token + issue real token pair.
  - `ValidateAccessToken` → verify JWT signature + `IsAccessActive`. Returns
    `userID` + `JTI` for middleware use.
  - `RefreshToken` → rotate refresh token with reuse detection; on `ErrTokenReuse`
    revoke all refresh tokens for the user.
  - `Logout` → revoke current access token + current refresh token.
  - `LogoutAll` → revoke all access + refresh tokens for the user.
  - `ListSessions` / `RevokeSession` → view and remotely revoke devices.
  - `GetUserPermissions` → check `PermCachePort`; on miss, `GetPermissionsForUser`
    from `RBACStore`, populate cache.

  `recovery.go`
  - `RequestPasswordReset` → issue OTT (`OTTStore`) + send email. *Always returns
    success* (avoid email enumeration).
  - `ResetPassword` → validate OTT + hash new password + `SetPasswordHash` (`user`)
    + `MarkUsed` OTT + **revoke all sessions**.

  `account.go`
  - `ChangePassword` → verify current password + hash new + `SetPasswordHash` +
    revoke *other* sessions (keep current).
  - `ChangeEmail` → `RequestEmailChange` (`user`) + send verification email to new
    address + `ConfirmEmailChange` + revoke all sessions.
  - `SuspendAccount` / `ReactivateAccount` → status change (`user`) + `LogoutAll`
    on suspend.
  - `DeleteAccountFresh(claims)` → verify session freshness + soft delete + PII scrub
    (`user`) + `LogoutAll`; `DeleteAccount(password)` is the deprecated password-taking form.

  `totp.go`
  - `GenerateTOTP` → reject if already enabled + generate TOTP key + generate 10
    backup codes + store hashes (`BackupCodeStore`) + store secret (`user`).
  - `EnableTOTP(code)` → validate first TOTP code → activate.
  - `DisableTOTPFresh(claims)` → verify session freshness + delete backup codes + clear
    secret (`DisableTOTP(password)` is deprecated).
  - `GetTwoFAStatus` → return user's current 2FA state.

  `rbac.go`
  - `CreateRole`, `UpdateRole`, `DeleteRole` (soft), `GetRole`, `ListRoles`.
  - `AssignRoleToUser` → assign + `PermCachePort.Invalidate`.
  - `RemoveRoleFromUser` → remove + `PermCachePort.Invalidate`.
  - `ListUserRoles`, `ListPermissions`, `ListRolePermissions`.
  - `SetRolePermission`, `RemoveRolePermission` + invalidate cache for all affected
    users.

  `admin.go`
  - `EnsureAdmin(email, password)` → idempotent: create user + assign `admin` role
    on first boot. Skips silently if admin email already exists.

A consuming app's HTTP handler calls **one** coarse method
(`app.Login(ctx, email, password, deviceInfo) (TokenPair, error)`) — not a
sequence of lower-level calls. This keeps the boundary coarse and serializable
(principle 5), and it is the interface the networked `identityclient` adapter
implements later (§10), so the one-line swap still holds.

> **Security cross-cutting concerns** (rate limiting at the edge, audit logging of
> auth events, transport-level CSRF/secure-cookie handling) belong to the
> **consuming app's HTTP adapter**, not to identity's domain — they are delivery
> concerns. Identity provides the hooks (`AttemptLimiter`, typed auth errors,
> session metadata); the app's edge wires them to its middleware.

---

## 7. How a consuming app uses identity (in-process)

```
github.com/ralvarezdev/finance/   (or /store — each is its own repo)
├── go.mod                        // require github.com/ralvarezdev/identity vX.Y.Z
├── app/                          // the app's OWN domain — never shared
└── cmd/finance/
    └── main.go                   // wires identity adapters at startup
```

The app depends on identity's **ports** and `app/` services, not on concrete
types. Wiring in `main.go`:

```go
// two pools, two roles (§8)
identityDB := mustOpen(identityDSN) // identity_svc role
appDB      := mustOpen(appDSN)      // app_svc role — no grants on identity tables
cache      := valkey.NewClient(cacheAddr)

// user slice
userSvc := user.NewService(userpg.NewStore(identityDB))

// auth adapters — one Postgres type satisfies all Postgres-backed ports
pgStore    := authpg.NewStore(identityDB)
permCache  := authcache.NewPermCache(cache)
preAuth    := authcache.NewPreAuth(cache)
hasher     := password.NewBcryptHasher()
issuer     := authjwt.NewIssuer(cfg.JWTSecret, cfg.AccessTTL)

// application services — ports injected individually; pgStore satisfies several
identityApp := identityapp.New(
    userSvc,
    pgStore,                 // AccessTokenStore
    pgStore,                 // RefreshTokenStore
    pgStore,                 // OTTStore
    pgStore,                 // BackupCodeStore
    pgStore,                 // RoleStore
    pgStore,                 // UserRoleStore
    pgStore,                 // PermissionStore
    permCache,
    preAuth,
    issuer,
    hasher,
    userLookupFrom(userSvc), // ACL: user.UserService → auth.UserLookup
    mailer,
    cfg,
)

app.Run(identityApp)
```

The ACL that satisfies decision §3.2 lives in `internal/`:

```go
// adapts user.UserService (rich domain) to auth.UserLookup (auth's narrow port)
func userLookupFrom(s user.UserService) auth.UserLookup { /* thin translation */ }
```

The app's calling code is identical whether the implementation is in-process or,
later, a network client (§10).

---

## 8. Table isolation — enforced by Postgres, not discipline

Identity is an in-process library sharing the **same Postgres instance** as the
app. Nothing in Go stops app code from running `SELECT * FROM users`. The boundary
is enforced at the database level with **two roles and two connection pools**.

```sql
-- identity owns all of its tables
CREATE ROLE identity_svc LOGIN PASSWORD '...';
GRANT SELECT, INSERT, UPDATE, DELETE ON
    users,
    access_tokens,
    refresh_tokens,
    one_time_tokens,
    backup_codes,
    roles,
    permissions,
    user_roles,
    role_permissions
TO identity_svc;

-- the app has ZERO access to identity's tables
CREATE ROLE app_svc LOGIN PASSWORD '...';
-- no grants on any identity table above
GRANT SELECT, INSERT, UPDATE, DELETE ON orders, products, /* ... */ TO app_svc;
```

In `main.go`, identity adapters receive the `identity_svc` pool; the app's
repositories receive the `app_svc` pool (§7). If app code queries `users` through
`appDB`, **Postgres rejects it** with a permission error — the invariant is
enforced by the database.

Cost: two DSNs in config, two pools in `main.go`. Required for any production
deployment.

---

## 9. Repos, modules, and the dev loop

- `identity` is **its own git repo**, an importable, versioned module.
- `email` is **its own git repo** (`github.com/ralvarezdev/email`).
- Apps are separate repos. Each pins versions in its `go.mod`.

### `go.work` for local cross-repo development
Check the repos out side by side under a plain (non-git) folder and stitch them
with a workspace file that is **never committed**:

```
~/dev/
├── go.work            // local only, NEVER committed
├── identity/
├── email/
├── app-one/
└── app-two/
```

```bash
cd ~/dev
go work init
go work use ./identity ./email ./app-one ./app-two
```

While active, an app importing `identity` resolves to the local checkout — edit
identity, the change is live in the app instantly, no tag/bump.

- **Never commit `go.work`** (or `go.work.sum`).
- Before tagging a release, verify the app builds against the *pinned* versions:
  ```bash
  GOWORK=off go build ./...
  ```

### Versioning
- `v0.x` while ports (`UserStore`, `Authenticator`, `TokenIssuer`, …) are moving.
- Cut `v1` once the ports stabilize.
- A breaking change to any port = **major** version bump.
- Each app upgrades on its own schedule.

---

## 10. The optional network phase (do NOT build preemptively)

Promote a domain to a ConnectRPC service **only** when a real reason exists:
independent scaling, or one shared live identity (single sign-on) across all apps.

### Proto is the wire contract only — never the domain
- The domain's contract is its **Go interfaces and types** (rich types, value
  objects, typed errors).
- Proto is the contract of the **network boundary** (wire types, no behavior).
- **Never let proto-generated structs be your domain model.**

### Two proto adapters, one on each side of the wire
- **Inbound (server):** a ConnectRPC handler in `<domain>/transport/connect.go`.
  Maps proto → domain types, calls the domain port, maps result → proto.
- **Outbound (client):** in each *app*, a thin wrapper (e.g.
  `internal/identityclient/`) wrapping the generated Connect client that
  **implements the application-service interface** (`identityApp`). The app keeps
  calling the same Go interface; the wrapper makes the RPC underneath. The app must
  **not** import the raw generated client directly.

### The one-line swap
```go
// in-process:
var idApp identityapp.Service = identityapp.New(userSvc, authn, mailer)

// networked (later) — same interface, different implementation:
var idApp identityapp.Service = identityclient.New(connectClient)

app.Run(idApp) // app logic byte-for-byte identical
```

### One repo, one binary, many services — but composable
`cmd/identityd/main.go` is **one binary** hosting the services on one Connect mux.
Make registration composable — one `Mount<Domain>` per slice — so a future binary
can serve a subset:

```go
func MountAuth(mux *http.ServeMux, a auth.Authenticator) { /* register */ }

// cmd/identityd/main.go — everything
MountUser(mux, userSvc); MountAuth(mux, authn)
```

### buf configuration for per-domain proto
- Proto in each slice (`<domain>/proto/v1/*.proto`); generated code in
  `<domain>/gen/v1/` and **committed** (CI check: regeneration produces no diff).
- **One buf workspace at the repo root** (`buf.work.yaml`).
- `buf.gen.yaml`'s `go_package_prefix` matches each file's physical path.
- Genuinely shared messages (timestamps, errors) go in `shared/proto/v1/`.

### "One login everywhere" / acting as an OAuth2 server
If the goal is SSO across your apps, identity becomes an OIDC **provider**.
**Do not implement the OIDC provider protocol yourself.** Wire in an existing
provider — Keycloak / Ory Hydra / Zitadel / Authentik, or hosted Auth0 / Clerk /
WorkOS. Identity stays thin: it owns the `User` model and account-linking rules and
delegates the token protocol to the provider. The apps become OAuth2 clients — the
`identityclient` outbound adapter already described, now speaking OIDC.

---

## 11. Build order (do these in sequence)

The library phase (steps 1–6) solves the stated problem — eliminate auth/user
duplication across apps — with **zero** distributed-systems and **zero** proto.

1. Scaffold the `identity` repo + `go.mod` (require `github.com/ralvarezdev/email`).
   Write README stating the §1 principles.

2. Build the **`user`** slice (infra-free first):
   - `user.go`: `User` entity, `Email` value object, `UserStatus` value object
     (`pending → active → suspended → deleted`), domain errors.
   - `service.go`: `UserService` port with the full account-lifecycle surface (§5).
   - `store.go`: `UserStore` port.
   - Then `postgres/store.go`: adapter implementing `UserStore`.

3. Build the **`auth`** slice (infra-free first):
   - `auth.go`: all value objects and entities — `AccessToken`, `RefreshToken`,
     `Session`, `TokenPair`, `Claims`, `UserIdentity`, `OneTimeToken`, `BackupCode`,
     `TOTPSetup`, `Role`, `Permission`, `OTTKind`, password policy, typed errors
     (full list in §5).
   - Port files: `service.go` (`Authenticator`), `store.go` (`AccessTokenStore`,
     `RefreshTokenStore`), `ott.go` (`OTTStore`), `backup.go` (`BackupCodeStore`),
     `preauth.go` (`PreAuthStore`), `rbac.go` (`RoleStore`, `UserRoleStore`,
     `PermissionStore`, `PermCachePort`), `token.go` (`TokenIssuer`),
     `hash.go` (`PasswordHasher`), `lookup.go` (`UserLookup`),
     `throttle.go` (`AttemptLimiter`).
   - Then adapters:
     - `password/hasher.go` — bcrypt; configurable cost; `NeedsRehash`.
     - `jwt/issuer.go` — one concrete `TokenIssuer` implementation; both access
       and refresh as JWTs in this adapter. Another adapter could use opaque tokens
       with no code changes in the domain.
     - `totp/totp.go` — TOTP key generation + code validation + backup code
       generation (uses `github.com/pquerna/otp/totp`).
     - `postgres/store.go` — one type satisfying `AccessTokenStore`,
       `RefreshTokenStore`, `OTTStore`, `BackupCodeStore`, `RoleStore`,
       `UserRoleStore`, `PermissionStore`.
     - `cache/perm.go` — implements `PermCachePort` (Valkey/Redis).
     - `cache/preauth.go` — implements `PreAuthStore` (Valkey/Redis, short TTL).

4. Build the **`app/`** layer — the full cross-domain surface:
   - `registration.go`: `Register`, `VerifyEmail`, `ResendVerification`.
   - `authentication.go`: `Login`, `CompleteTwoFA`, `ValidateAccessToken`,
     `RefreshToken`, `Logout`, `LogoutAll`, `ListSessions`, `RevokeSession`,
     `GetUserPermissions`.
   - `recovery.go`: `RequestPasswordReset`, `ResetPassword`.
   - `account.go`: `ChangePassword`, `ChangeEmail`, `SuspendAccount`,
     `ReactivateAccount`, `DeleteAccount`, `DeleteAccountFresh`.
   - `totp.go`: `GenerateTOTP`, `EnableTOTP`, `DisableTOTP`, `DisableTOTPFresh`,
     `GetTwoFAStatus`.
   - `rbac.go`: full role/permission management surface.
   - `admin.go`: `EnsureAdmin`.
   - Write the `userLookupFrom` ACL in `internal/`.

5. Wire **one app** against identity **in-process** using `go.work`, with **two
   Postgres roles + Valkey** (§8). Prove the full surface works end to end:
   register → verify → login → TOTP setup + enable → login with 2FA → refresh →
   list sessions → revoke session → logout → reset password → change email →
   RBAC: create role → assign → check permissions.

6. `GOWORK=off go build` to verify against pins → tag `identity v0.1.0` → pin the
   version in the app's `go.mod`. Onboard the second app.

Optional later phases (only when a concrete reason appears):

7. **External login:** add `auth/oauth/` OIDC adapter behind the existing
   `Authenticator` port. Pure addition; no other code changes.
8. **Go networked / "one login everywhere":** see §10.

---

## 12. Invariants the agent must never violate

1. Domain files import no infrastructure and no generated proto code. Direction is
   always `adapter → domain`.
2. No single flat `domain` god-package. `user` and `auth` stay separate.
3. Adapters live in subpackages; importing one domain never drags in another's
   infrastructure.
4. `auth` never imports `user`. The seam is `auth.UserLookup`, satisfied by an ACL
   in `internal/` that adapts `user.UserService`.
5. Every infrastructure concern is behind a port: `TokenIssuer`, `PasswordHasher`,
   `AccessTokenStore`, `RefreshTokenStore`, `OTTStore`, `BackupCodeStore`,
   `PreAuthStore`, `RoleStore`, `UserRoleStore`, `PermissionStore`, `PermCachePort`,
   `AttemptLimiter`. None is inlined into the domain.
6. Both access and refresh tokens are persisted as SHA-256 hashes — never raw values.
   Access token revocation requires a DB lookup (`IsAccessActive`). Refresh token
   rotation uses `RotateRefresh`; a reused token (`ErrTokenReuse`) triggers full
   revocation via `RotatedFromID` lineage.
7. TOTP secrets and backup code hashes are stored; raw backup codes are shown exactly
   once and never persisted. `DisableTOTPFresh` requires a fresh session (`auth_time`
   within `Config.FreshSessionAge`) and deletes all stored TOTP state atomically; the
   password-taking `DisableTOTP` is deprecated.
8. Pre-auth tokens (2FA pending) live in a fast cache (`PreAuthStore`), not Postgres.
   They are short-lived and consumed exactly once by `CompleteTwoFA`.
9. Permission resolution goes through `PermCachePort` first; cache is invalidated
   whenever a role or permission assignment changes for a user.
10. Permission *enforcement* belongs to the consuming app's middleware, not to
    identity. Identity provides `GetUserPermissions`; the app decides what to block.
11. Every security-relevant state change revokes sessions appropriately:
    - Password change → revoke other sessions (keep current).
    - Password reset → revoke all sessions.
    - Email change → revoke all sessions.
    - Suspend → revoke all sessions.
    - Delete → revoke all sessions.
12. `UserStatus` is a value object with explicit legal transitions
    (`pending → active`, `active ↔ suspended`, `active/suspended → deleted`).
    No scattered booleans (`is_verified`, `is_active`) on `User`.
13. Password hashing (`PasswordHasher`) belongs to `auth`, never `user`. `user`
    stores and retrieves the hash; it never calls a crypto library.
14. `EnsureAdmin` is idempotent and safe to call on every boot. It never updates an
    existing user.
15. Apps depend on ports / `app/` services, never on concrete adapters or proto types.
16. Apps reach identity data only through identity's interface — enforced by a
    separate Postgres role with no grants on identity's tables (§8).
17. Cross-domain orchestration lives in `app/`; the domains never orchestrate each
    other.
18. `email` is an external module (`github.com/ralvarezdev/email`); identity
    consumes its `Mailer` port and composes message content itself.
19. Ports are coarse-grained (whole capabilities) and speak only in plain,
    serializable data.
20. `go.work` is never committed.
21. No proto, no `gen/`, no `transport/`, no `cmd/identityd` until the network
    phase is actually triggered (§10).
22. Generated proto code, when it exists, is committed with a no-diff CI check.
23. Never hand-roll OAuth2/OIDC; use libraries (client) or an existing provider
    (server).
24. External login is the only remaining optional phase — add only when a concrete
    requirement exists.
