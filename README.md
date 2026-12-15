# identity

A reusable Go module owning a single bounded context: who a user is and how they prove it. It covers user accounts, authentication, sessions, TOTP/2FA, WebAuthn, RBAC and the tenant layer above the pools (ADR 0009). The gin and OpenTelemetry adapters live in this repository as [`gin`](gin/README.md) (`go.ralva.dev/identity/gin`) and [`otel`](otel/README.md) (`go.ralva.dev/identity/otel`).

---

## Core principles

1. **Code reuse is a packaging problem, not a topology problem.** Shared module, not microservices.
2. **Ports and adapters (hexagonal).** Each domain exposes narrow Go interfaces. Infrastructure lives in adapter subpackages that implement them. The domain depends on nothing concrete.
3. **Vertical slices.** Each domain (`user`, `auth`) is self-contained; extracting it to its own repo is a folder move, not a refactor.
4. **The domain imports no infrastructure.** Domain `.go` files import no driver, no crypto library, no generated proto code. Dependency direction is always `adapter -> domain`.
5. **Coarse, serializable boundaries.** Ports speak in plain data and are network-ready for free.
6. **Apps reach identity data only through identity's interface**, enforced at the Postgres level by separate roles and connection pools (section 8 of the spec).

## Slices

- **`user/`** — user entity, email value object, account lifecycle (`pending -> active -> suspended -> deleted`).
- **`auth/`** — token lifecycle, session management, TOTP/2FA, RBAC, all driven ports. `auth/jwt` holds the HS256 `Issuer`, the EdDSA `KeyedIssuer` with its JWKS, and the verify-only `Verifier` and `JWKSClient`.
- **`org/`** — tenants (the customer boundary), their pools, applications (the OIDC clients and token audiences), the host map and invite-only memberships. `org.Service` carries the tenant lifecycle, the quotas, the permission catalog, the platform audit and the pool suspension.
- **`serviceaccount/`** — an application backend's machine credentials (client id and secret, rotation, revocation).
- **`scope/`** — the pool, the tenant and the application a call acts in, carried on the context and read by the row-level-security policies (`app.pool_id`, `app.tenant_id`).
- **`oauth/`** — MCP-facing OAuth 2.1 authorization server: PKCE `S256`, pre-registered clients + CIMD (`oauth/cimd`), RFC 8707 resource binding, rotating refresh tokens, and optional `oauth/migrations`.
- **`pat/`** — Personal Access Tokens: long-lived Bearer credentials that resolve to the same `auth.Claims` as a cookie session.
- **the module root (`package identity`)** — cross-domain use cases (Register, Login, ResetPassword, CreatePAT, AuthenticatePAT, ...), built with `identity.New`.
- **`tokenhash/`** — the digest persisted for a bearer secret (`tokenhash.Sum`).
- **`migrate/`** — applies the schema: the core and, opt-in, the optional slices, each in its own version table.

## Schema migrations

`migrate.Up` applies the core schema, which is what most consumers need:

```go
if err := migrate.Up(ctx, db); err != nil { ... } // core only
```

An optional feature ships its schema as a `migrate.Slice` — its own embedded goose files, its own
version table (`identity_<name>_schema_version`) and the slices it runs after. Build it from the
slice's own `migrations` package (which holds only the embedded SQL) and pass the ones you use; the
core always runs first and the slices follow in dependency order:

```go
// Build each slice from its own embedded migrations package.
org := migrate.Slice{Name: "org", FS: orgMigrationsFS}
if err := migrate.Up(ctx, db, org); err != nil { ... }
// or: migrate.Up(ctx, db, org, migrate.Slice{Name: "teams", FS: teamsMigrationsFS, After: []string{"org"}})
```

A slice's tables may hold foreign keys into core tables, never into another slice's (cross-slice
links are plain ids). A prerequisite left out of the call is `migrate.ErrMissingSlice` before
anything runs, not a foreign key violation halfway. `migrate.Status(ctx, db, slices...)` reports
every segment, core first. Nothing moves out of the core history: the tables of the slices that
exist today stay in `identity_schema_version` (ADR 0001).

<!-- diagram: docs/diagrams/migrate-slices.mmd -->
```mermaid
flowchart LR
    core["core<br/>identity_schema_version"] --> org["org slice<br/>identity_org_schema_version"]
    core --> teams["teams slice<br/>After: org"]
    org --> teams
    hint["A prerequisite left out of the call is ErrMissingSlice<br/>before anything runs, not a foreign key halfway"]
```
<!-- /diagram -->

## Quick start (in-process)

`identity.New` builds the auth service itself from the individual ports, so you
wire adapters once and hand them over in one `identity.Deps`. It returns an error
naming the first nil dependency instead of panicking on first use, and takes
options that adjust the configuration before wiring. The snippet below assumes
`pool` (`*pgxpool.Pool`), `vk` (`valkey.Client`) and `mailer` (`email.Mailer`)
already exist; error handling is elided.

```go
import (
    "golang.org/x/crypto/bcrypt"

    "go.ralva.dev/identity/v3"
    "go.ralva.dev/identity/v3/auth"
    authvalkey "go.ralva.dev/identity/v3/auth/valkey"
    authjwt "go.ralva.dev/identity/v3/auth/jwt"
    "go.ralva.dev/identity/v3/auth/password"
    authpg "go.ralva.dev/identity/v3/auth/postgres"
    authtotp "go.ralva.dev/identity/v3/auth/totp"
    authwebauthn "go.ralva.dev/identity/v3/auth/webauthn"
    "go.ralva.dev/identity/v3/migrate"
    "go.ralva.dev/identity/v3/user"
    userpg "go.ralva.dev/identity/v3/user/postgres"
)

// Apply identity's schema first (see identity/migrate), then wire the ports.
webAuthn, _ := authwebauthn.New(authwebauthn.Config{
    RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"},
})
issuer, _ := authjwt.NewChecked(authjwt.Config{ // rejects a secret under 32 bytes
    Secret: jwtSecret, AccessTTL: 15 * time.Minute, RefreshTTL: 30 * 24 * time.Hour,
})

identityApp, err := identity.New(identity.Deps{
    Users:     user.NewService(userpg.NewStore(pool)),
    Store:     authpg.NewStore(pool), // one *Store satisfies all eight auth store ports
    PermCache: authvalkey.NewPermCache(vk),
    PreAuth:   authvalkey.NewPreAuth(vk),
    Issuer:    issuer,
    Hasher:    password.New(bcrypt.DefaultCost),
    Limiter:   authvalkey.NewThrottle(vk, 10, 15*time.Minute),
    TOTP:      authtotp.New(),
    WebAuthn:  webAuthn,
    Mailer:    mailer,
    Config: identity.Config{
        Auth: auth.Config{PreAuthTTL: 5 * time.Minute, PermCacheTTL: time.Minute, PasswordMinLen: 12},
    },
})
```

`identity.New` takes options after `Deps`; `identity.With(fn)` changes the
configuration before the service is wired.

Session endpoints take the caller's **raw refresh token** (the cookie value),
never a hash: `identityApp.ListSessions(ctx, userID, rawRefresh)` marks the
caller's own session, and `identityApp.ChangePassword(..., rawRefresh)` keeps
that session alive while revoking the rest. `tokenhash.Sum` is exported for
consumers that need to look a token up by hash themselves.

## Architecture

The diagrams below are derived from the exported API. Package paths are relative to `go.ralva.dev/identity/v3`.

### Package and dependency flow

Dependencies point inward: adapters implement ports declared by the domain packages, and the root `identity` package sequences them.

<!-- diagram: docs/diagrams/package-flow.mmd -->
```mermaid
flowchart TD
    consumer["Consuming app / identitygin"] --> root

    subgraph root_layer["Use-case layer"]
        root["identity (root)<br/>Service, Deps, Config"]
    end

    subgraph domain["Domain packages and the ports they declare"]
        user["user<br/>User, Email, Accounts, Store"]
        auth["auth<br/>Service, TokenIssuer, AuthStore ports,<br/>PermCachePort, PreAuthStore, CeremonyStore,<br/>AttemptLimiter, PasswordHasher, TOTPPort, WebAuthnPort"]
        pat["pat<br/>PersonalAccessToken, Repository"]
        org["org<br/>Tenant, Pool, Application, Membership, Repository"]
        serviceaccount["serviceaccount<br/>Account, Repository"]
        scope["scope<br/>pool / tenant / application in context"]
        tokenhash["tokenhash<br/>Sum"]
    end

    subgraph adapters["Adapters"]
        pg["Postgres stores<br/>user/postgres, auth/postgres, pat/postgres,<br/>org/postgres, serviceaccount/postgres"]
        pgthrottle["auth/postgres Throttle"]
        valkey["auth/valkey<br/>PermCache, PreAuth, Ceremonies,<br/>TOTPReplay, Throttle"]
        mem["auth/memory<br/>PermCache, PreAuth, Ceremonies"]
        jwt["auth/jwt<br/>Issuer (HS256), KeyedIssuer (EdDSA, ML-DSA),<br/>Verifier, JWKSClient, StaticKeys"]
        pw["auth/password Hasher"]
        totp["auth/totp Adapter, SecretBox"]
        wa["auth/webauthn Adapter"]
        mail["email.Mailer + EmailComposer<br/>(external email module)"]
    end

    migrate["migrate / migrations"] -.-> pg

    root --> user
    root --> auth
    root --> pat
    root --> mail
    auth --> tokenhash
    pat --> tokenhash
    serviceaccount --> tokenhash

    pg -->|implements| user
    pg -->|implements| auth
    pg -->|implements| pat
    pg -->|implements| org
    pg -->|implements| serviceaccount
    pg --> scope
    pgthrottle -->|implements| auth
    valkey -->|implements| auth
    mem -->|implements| auth
    jwt -->|implements| auth
    pw -->|implements| auth
    totp -->|implements| auth
    wa -->|implements| auth
```
<!-- /diagram -->

### Domain model

The entities and value objects of the user, auth, org, serviceaccount and pat packages.

<!-- diagram: docs/diagrams/domain-model.mmd -->
```mermaid
classDiagram
    direction LR

    class Tenant {
        +string ID
        +string Code
        +string Name
        +string AdminPoolID
        +string DefaultPoolID
        +int MaxPools
        +int MaxApplications
    }
    class Pool {
        +string ID
        +string Code
        +string Name
        +string TenantID
    }
    class Application {
        +string ID
        +string Code
        +string PoolID
        +bool RequireMembership
        +bool IsRoot
    }
    class Membership {
        +string UserID
        +string AppID
        +MembershipStatus Status
        +string GrantedBy
    }
    class User {
        +string ID
        +string PoolID
        +Email Email
        +Status Status
        +bool TOTPEnabled
        +Activate()
        +Suspend()
        +Reactivate()
        +Delete()
    }
    class RefreshToken {
        +string ID
        +string UserID
        +string Hash
        +bool Rotated
        +string RotatedFromID
    }
    class AccessToken {
        +string ID
        +string UserID
        +string Hash
    }
    class Session {
        +string ID
        +string UserAgent
        +string IP
        +bool Current
    }
    class Role {
        +string ID
        +string Code
    }
    class Permission {
        +string ID
        +string Code
    }
    class Credential {
        +string ID
        +string UserID
        +uint32 SignCount
    }
    class PersonalAccessToken {
        +string ID
        +string UserID
        +string TokenHash
        +Check()
    }
    class ServiceAccount {
        +string ID
        +string ClientID
        +string AppID
    }
    class Claims {
        +string Subject
        +string UserID
        +string TokenID
    }

    Tenant "1" o-- "*" Pool : owns
    Tenant "1" --> "0..1" Pool : admin pool
    Tenant "1" --> "0..1" Pool : default pool
    Pool "1" o-- "*" User : contains
    Pool "1" o-- "*" Application : serves
    User "1" --> "*" Membership
    Application "1" --> "*" Membership
    User "1" --> "*" RefreshToken
    User "1" --> "*" AccessToken
    RefreshToken ..> Session : projected as
    User "*" --> "*" Role : UserRoleStore
    Role "*" --> "*" Permission
    User "1" --> "*" Credential : WebAuthn
    User "1" --> "*" PersonalAccessToken
    Application "1" --> "*" ServiceAccount
    AccessToken ..> Claims : validated into
```
<!-- /diagram -->

### Ports and adapters

Each port is declared in a domain package; the adapters on the right implement it.

<!-- diagram: docs/diagrams/ports-adapters.mmd -->
```mermaid
classDiagram
    direction LR

    class AuthStore {
        <<interface>>
        AccessTokenStore
        RefreshTokenStore
        OTTStore
        BackupCodeStore
        RoleStore
        UserRoleStore
        PermissionStore
        CredentialStore
    }
    class UserStore {
        <<interface>>
        user.Store
    }
    class PATRepository {
        <<interface>>
        pat.Repository
    }
    class OrgRepository {
        <<interface>>
        org.Repository
    }
    class SARepository {
        <<interface>>
        serviceaccount.Repository
    }
    class TokenIssuer {
        <<interface>>
        +IssueAccess()
        +IssueRefresh()
        +ValidateAccess()
    }
    class KeySource {
        <<interface>>
        +Key()
    }
    class PermCachePort {
        <<interface>>
    }
    class PreAuthStore {
        <<interface>>
    }
    class CeremonyStore {
        <<interface>>
    }
    class AttemptLimiter {
        <<interface>>
    }
    class TOTPReplayGuard {
        <<interface>>
    }
    class PasswordHasher {
        <<interface>>
    }
    class TOTPPort {
        <<interface>>
    }
    class SecretBox {
        <<interface>>
    }
    class WebAuthnPort {
        <<interface>>
    }

    class authpg_Store["auth/postgres.Store"]
    class userpg_Store["user/postgres.Store"]
    class patpg_Store["pat/postgres.Store"]
    class orgpg_Store["org/postgres.Store"]
    class sapg_Store["serviceaccount/postgres.Store"]
    class jwt_Issuer["jwt.Issuer"]
    class jwt_KeyedIssuer["jwt.KeyedIssuer"]
    class jwt_StaticKeys["jwt.StaticKeys"]
    class jwt_JWKSClient["jwt.JWKSClient"]
    class valkey_PermCache["valkey.PermCache"]
    class memory_PermCache["memory.PermCache"]
    class valkey_PreAuth["valkey.PreAuth"]
    class memory_PreAuth["memory.PreAuth"]
    class valkey_Ceremonies["valkey.Ceremonies"]
    class memory_Ceremonies["memory.Ceremonies"]
    class valkey_Throttle["valkey.Throttle"]
    class authpg_Throttle["auth/postgres.Throttle"]
    class valkey_TOTPReplay["valkey.TOTPReplay"]
    class password_Hasher["password.Hasher"]
    class totp_Adapter["totp.Adapter"]
    class totp_SecretBox["totp.SecretBox"]
    class webauthn_Adapter["webauthn.Adapter"]

    AuthStore <|.. authpg_Store
    UserStore <|.. userpg_Store
    PATRepository <|.. patpg_Store
    OrgRepository <|.. orgpg_Store
    SARepository <|.. sapg_Store
    TokenIssuer <|.. jwt_Issuer
    TokenIssuer <|.. jwt_KeyedIssuer
    KeySource <|.. jwt_StaticKeys
    KeySource <|.. jwt_JWKSClient
    PermCachePort <|.. valkey_PermCache
    PermCachePort <|.. memory_PermCache
    PreAuthStore <|.. valkey_PreAuth
    PreAuthStore <|.. memory_PreAuth
    CeremonyStore <|.. valkey_Ceremonies
    CeremonyStore <|.. memory_Ceremonies
    AttemptLimiter <|.. valkey_Throttle
    AttemptLimiter <|.. authpg_Throttle
    TOTPReplayGuard <|.. valkey_TOTPReplay
    PasswordHasher <|.. password_Hasher
    TOTPPort <|.. totp_Adapter
    SecretBox <|.. totp_SecretBox
    WebAuthnPort <|.. webauthn_Adapter
```
<!-- /diagram -->

### Services and token types

The facade types a consuming application holds, with their main methods and collaborators.

<!-- diagram: docs/diagrams/services-tokens.mmd -->
```mermaid
classDiagram
    direction TB

    class IdentityService["identity.Service"] {
        +Register()
        +Login()
        +RefreshToken()
        +Logout()
        +ResetPassword()
        +CreatePAT()
        +AuthenticatePAT()
        +WaitMail()
    }
    class AuthService["auth.Service"] {
        +Authenticate()
        +CompleteTwoFA()
        +IssueTokenPair()
        +Refresh()
        +ValidateAccess()
        +GetPermissionsForUser()
    }
    class UserService["user.Service"]
    class OrgService["org.Service"] {
        +CreatePool()
        +CreateApplication()
        +GrantMembership()
        +CanEnter()
    }
    class SAService["serviceaccount.Service"] {
        +Create()
        +Authenticate()
        +RotateSecret()
        +Revoke()
    }
    class TokenIssuer {
        <<interface>>
    }
    class Issuer["jwt.Issuer (HS256)"] {
        +IssueAccess()
        +IssueRefresh()
        +ValidateAccess()
    }
    class KeyedIssuer["jwt.KeyedIssuer (EdDSA)"] {
        +IssueAccess()
        +IssueRefresh()
        +IssueServiceAccess()
        +ValidateAccess()
        +JWKS()
    }
    class Verifier["jwt.Verifier"] {
        +ValidateAccess()
        +ValidateAccessFor()
    }
    class KeySource {
        <<interface>>
        +Key()
    }
    class JWKSClient["jwt.JWKSClient"] {
        +Key()
    }
    class SigningKey["jwt.SigningKey"]
    class PublicKey["jwt.PublicKey"]
    class JWKS["jwt.JWKS"] {
        +JSON()
    }

    IdentityService --> AuthService
    IdentityService --> UserService
    AuthService --> TokenIssuer
    TokenIssuer <|.. Issuer
    TokenIssuer <|.. KeyedIssuer
    KeyedIssuer --> SigningKey : Active
    KeyedIssuer --> PublicKey : Retired
    KeyedIssuer --> JWKS : publishes
    JWKS ..> JWKSClient : served over HTTP
    Verifier --> KeySource
    KeySource <|.. JWKSClient
    SAService ..> KeyedIssuer : consumer wires Authenticate then IssueServiceAccess
```
<!-- /diagram -->

### Login, token issue and refresh

Password login (with the optional TOTP step) issues a token pair; refresh rotates the refresh token and revokes the user's sessions on reuse.

<!-- diagram: docs/diagrams/login-refresh.mmd -->
```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as identity.Service
    participant A as auth.Service
    participant L as AttemptLimiter
    participant U as UserLookup / user store
    participant I as TokenIssuer
    participant P as PreAuthStore
    participant DB as AuthStore (Postgres)

    C->>S: Login(email, password, device)
    S->>A: Authenticate(email, password, device)
    A->>L: Check(key)
    A->>U: FindByEmail(email)
    A->>A: PasswordHasher.Verify(password, hash)
    alt wrong password or unknown user
        A->>L: RecordFailure(key)
        A-->>C: ErrInvalidCredentials
    else TOTP enabled
        A->>P: store pre-auth token
        A-->>C: Result{NeedsTwoFA, PreAuthToken}
        C->>S: CompleteTwoFA(preAuthToken, code, device)
        S->>A: CompleteTwoFA(...)
        A->>P: consume pre-auth token
    end
    A->>L: Reset(key)
    A->>I: IssueAccess(userID, Claims)
    I-->>A: AccessToken (Raw JWT, Hash)
    A->>DB: SaveAccessToken(access)
    A->>I: IssueRefresh(userID, device)
    I-->>A: RefreshToken (Raw opaque, Hash)
    A->>DB: SaveRefreshToken(refresh)
    A-->>C: Result{Pair: TokenPair{Access, Refresh}}

    Note over C,DB: Later, the access token has expired
    C->>S: RefreshToken(rawRefresh, device)
    S->>A: Refresh(rawRefresh, device)
    A->>DB: FindRefreshTokenByHash(tokenhash.Sum(raw))
    A->>U: FindByID(userID) must be active
    A->>I: IssueAccess + IssueRefresh
    A->>DB: RotateRefreshToken(oldHash, newRT)
    alt old token already rotated (reuse)
        A->>DB: RevokeAllRefreshTokens + RevokeAllAccessTokens
        A-->>C: ErrTokenReuse
    else rotated
        A->>DB: SaveAccessToken(newAccess)
        A-->>C: TokenPair{Access, Refresh}
    end
```
<!-- /diagram -->

### Verify-only service via JWKS

A service holding only a `Verifier` checks tokens against the issuer's published keys, with the algorithms it allows (EdDSA unless configured). HS256 tokens are rejected on both sides.

<!-- diagram: docs/diagrams/jwks-verify.mmd -->
```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as Resource service
    participant V as jwt.Verifier
    participant J as jwt.JWKSClient
    participant K as Issuer: KeyedIssuer.JWKS()
    participant KI as Issuer: KeyedIssuer.ValidateAccess

    C->>R: request with Bearer access token
    R->>V: ValidateAccessFor(ctx, raw, audience)
    V->>V: parse header, allow only VerifierConfig.Accept (default EdDSA)
    V->>J: VerificationKey(ctx, kid)
    alt kid cached and within TTL
        J-->>V: key bound to its algorithm
    else unknown kid (key rotation)
        J->>K: GET JWKS URL (rate-limited by MinRefresh)
        K-->>J: JWKS JSON
        J-->>V: key, or false
    end
    V->>V: verify signature, exp, nbf, iss, aud
    alt valid
        V-->>R: auth.Claims
        R-->>C: 200
    else expired / bad signature / unknown kid / HS256 token
        V-->>R: ErrTokenExpired or ErrTokenInvalid
        R-->>C: 401
    end
```
<!-- /diagram -->

### Choosing the signing algorithm

The vetted list is in code (`jwt.Algorithms()`): `EdDSA`, `ML-DSA-65`, `ML-DSA-44` (ADR 0012). A deployment selects
by configuration and cannot define its own suite. Every key is bound to one algorithm.

| What is chosen | Configuration |
|---|---|
| What the issuer signs with | the key file: `identity keys generate jwt --alg ML-DSA-65`, read with `jwt.ParseSignerPEM` |
| What else the issuer publishes and verifies | `KeyedConfig.Published` (`jwt.ParsePublicKeyPEM`) and `Retired` |
| Both of the above, as one path | a key directory: `identity keys rotate`, read with `jwt.LoadKeyDir` |
| What the issuer accepts | `KeyedConfig.Accept`; empty means the algorithms of its keys |
| What a verifier accepts | `VerifierConfig.Accept`; **empty means EdDSA only** |

```go
signer, err := jwt.ParseSignerPEM(keyPEM)       // the algorithm follows the key
accept, err := jwt.ParseAlgorithms(acceptList)  // "EdDSA,ML-DSA-65"; "" is the default
issuer, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{Signer: signer, Accept: accept /* ... */})
verifier, err := jwt.NewVerifier(jwt.VerifierConfig{Keys: jwksClient, Accept: accept /* ... */})
```

To move from one algorithm to another: list both in every verifier's `Accept`, publish the new key, make it the
`Signer`, wait out the access-token lifetime, then drop the old key and the old name.

## Tenants and multi-pool

A **tenant** is the customer above the pool (ADR 0009): it owns pools, and a pool owns applications. Every tenant is
born with two pools — its `TenantAdminPool` (`<code>-admin`, where its administrators sign in, with a console
application) and its `TenantDefaultPool` (`<code>-default`, where its end users go) — plus per-tenant quotas
(`max_pools`, `max_applications`). The seeded `RootTenant` holds the operators (`RootPool`, `RootApp`), cannot be
deleted and is exempt from quotas. A person does not cross tenants.

<!-- diagram: docs/diagrams/tenant-hierarchy.mmd -->
```mermaid
flowchart TD
    subgraph root["Root tenant (seeded, protected)"]
        rootpool["RootPool"] --> rootapp["RootApp<br/>is_root"]
    end
    subgraph customer["A tenant"]
        admin["TenantAdminPool<br/>code-admin"] --> console["console application<br/>code-console"]
        def["TenantDefaultPool<br/>code-default"] --> users["end users"]
    end
    tenant["Tenant<br/>max_pools, max_applications"] --> admin
    tenant --> def
```
<!-- /diagram -->

**Isolation is opt-in and lives in the database.** `migrations/rls` turns on and **forces** row-level security on the
pool-scoped tables, with `pool_isolation` (`pool_id = app.pool_id`) and `tenant_isolation` (`id = app.tenant_id`); a
setting that is unset matches no row. The stores set both from the context (`WithRowLevelSecurity`), so a call without a
pool fails closed with `WithRequiredPool`.

A deployment needs two credentials, and they answer different questions:

<!-- diagram: docs/diagrams/two-planes.mmd -->
```mermaid
flowchart LR
    subgraph go["Application plane: who authorizes"]
        op["Operator<br/>root tenant + system:*"]
        tadmin["Tenant administrator<br/>own tenant + pool:create ..."]
        svc["identity.Service<br/>requirePlatform, permissions"]
    end
    subgraph pg["Database plane: which connection executes"]
        app["Application role<br/>subject to every policy"]
        plat["Platform role<br/>BYPASSRLS"]
        owner["Owner<br/>DDL; FORCE binds it too"]
    end
    op --> svc
    tadmin --> svc
    svc -->|"request traffic<br/>app.pool_id + app.tenant_id"| app
    svc -->|"tenant lifecycle, suspension,<br/>retention, backfills"| plat
    app -->|"policies + guard triggers"| rows[(rows)]
    plat -->|"skips the policies"| rows
    owner -->|"migrate up, rls.Enable"| rows
```
<!-- /diagram -->

The guard triggers refuse what the policy alone would allow: the suspension and `allow_shared` of a pool (046), its
rename and delete (047), `user_pools.tenant_id` (048), the ceilings, code and deletion of a tenant (049), the quota on
insert (050), `is_root` plus the audit trail (051), and a deletion that cannot be undone, the tenant code shape and an
application that stays in its tenant (052). `identity validate --multi-pool --dsn <app> --platform-dsn
<platform>` reads the catalog and fails closed when a protected table has no policy, when the application role owns a
table or has `BYPASSRLS`, when the platform role does not bypass, or when the application role inherits the platform
one.

Read [the privilege model](docs/guides/privilege-model.md) for the four words (`root`, `system`, `platform`, `owner`) and
[operating identity with row-level security](docs/guides/row-level-security.md) for the two roles, the cost and the
quiet failures.

## Hardening options

All off by default, so zero-value config behaves as before.

`identity.Config` fields:

- **`ProtectLastAdmin`** — `DeleteRole`, `RemoveRoleFromUser`, `SuspendAccount`, `DeleteAccount` and `AdminDeleteUser` refuse to leave the admin role without an active member (`ErrLastAdmin`); best-effort, a read before the write can race.
- **`AsyncMail`** (+ `MailErrorHook`, `AsyncMailWorkers`, `AsyncMailQueue`, `AsyncMailTimeout`) — password-reset and resend mail runs in the background so latency does not reveal whether an account exists. The queue is bounded and non-blocking: when full the job is dropped, reported to the hook as `ErrMailQueueFull`, and the caller still gets nil; panics in the mailer or hook are contained; call `WaitMail` on shutdown.
- **`PATMaxTTL`** — personal access tokens must expire within this duration (`ErrPATTTLExceeded`).
- **`MaxUserPageSize` / `MaxUserSearchResults`** — the caps of `ListUsers`/`ListUsersFiltered` and `SearchUsersByEmail`; zero or negative keeps the defaults (200 and 20). `list` is still clamped to `[1, MaxUserPageSize]`, with `DefaultUserPageSize` (50) when the caller passes a non-positive limit.
- **`authvalkey.NewPermCacheWithVersionTTL(client, ttl)`** — `NewPermCache` with a custom lifetime for the permission-cache version keys (default `authvalkey.DefaultPermVersionTTL`, 24 h); they only have to outlive one database read between `GetWithEpoch` and `SetIfEpoch`.
- **`WithFlowLimit(flow, limiter)`** (an option on `New`) — a `ratelimit.Limiter` per flow (`FlowRegister`, `FlowPasswordReset`, `FlowResendVerification`, `FlowEmailChange`, `FlowOAuthCallback`), for example `ratelimit.PerWindow(3, time.Hour)`. A spent limit returns `*RateLimitedError` (`errors.Is` `ErrRateLimited`) before any work; the key is charged before the account lookup so it reveals nothing about which addresses have an account, and a limiter failure lets the request through. Login and the second factor keep the failed-attempt lockout.
- **Login lockout** — failed password attempts are counted per address **and client IP** (`login:<email>|<ip>`, filled from `DeviceInfo.IP`), so someone who only knows an address can no longer lock its owner out from another one; the second factor keeps its per-user counter. Give the IP a trustworthy value: in `identitygin` that means configuring gin's trusted proxies and calling `TrustProxies` + `CheckTrustedProxies` at startup, since a spoofable `X-Forwarded-For` is a fresh counter per request. An empty IP falls back to the account-wide counter of earlier versions, and `CheckAttempts`/`RecordFailure`/`ResetAttempts` take the same IP. The threshold and window stay on the limiter (`authvalkey.NewThrottle(vk, 10, 15*time.Minute)`, `authpg.NewThrottle(pool, 10, 15*time.Minute)`).
- **`WithStepUp(StepUpConfig{Verifier, After})`** (an option on `New`) — a CAPTCHA-style step-up for the gap the per-IP lockout leaves: after `After` wrong passwords for one address **across client IPs** (5 by default), a login must carry a proof the `auth.ChallengeVerifier` accepts, otherwise it returns `auth.ErrChallengeRequired` (428 in `identitygin`). Read the proof from the login body and call `LoginWithChallenge(ctx, email, password, device, proof)`; `Login` is the same without one. A rejected or missing proof is not a credential attempt, and a successful login resets the budget. `New` refuses a budget with no verifier (`auth.ErrChallengeConfig`).
- **Passkey sign-in with no email** — set `webauthn.Config.ResidentKey` (`ResidentKeyPreferred`) so new passkeys are discoverable, then `BeginDiscoverableWebAuthnLogin` / `FinishDiscoverableWebAuthnLogin` (routes: `identitygin.PasskeyLoginRoutes`). The user comes from the signed user handle; user verification is always required, so no second factor follows. Test it with `identitytest.Passkey`.
- **`SuspendAccountFor(ctx, id, SuspendOptions{Until, Reason, By})`** — suspend with a reason, the actor and an optional end, kept in `User.Suspension` (the reason is for administrators; the user is only told the account is inactive). An elapsed suspension ends at the account's next sign-in or refresh; `ReactivateExpired(ctx)` is the backstop for the accounts nobody signs in to (run it from a scheduled job; it returns how many it lifted), `ListUsersFiltered(ctx, user.ListFilter{Status, ExpiredSuspensions}, limit, after)` lists them for the admin screen, and `WithAfterSuspend` reports every suspension. Needs migration 028.
- **`Impersonate(ctx, actorClaims, targetUserID, reason)`** — an administrator acts as a user for support: an access token with the `act` claim (RFC 8693, `Claims.Actor`), no refresh token, refused for oneself, administrators and inactive accounts, and refused by everything gated on a fresh session. Gate the route with a permission; record it with `WithAfterImpersonate`/`WithAfterEndImpersonation`; mount `identitygin.RejectImpersonation` on the routes that take only a user id (password change, TOTP, passkeys). `EndImpersonation` revokes the token. `WithImpersonationTTL(d)` (or `auth.Config.ImpersonationTTL`) shortens it below the access token's; zero keeps the access lifetime and a larger value is capped to it. `WithImpersonationPolicy` refuses a target by your own policy (opt-out, tier) with the account already loaded; wrap `auth.ErrImpersonationDenied` for a 403.
- **`WithPasswordPolicy(policies...)`** (an option on `New`) — extra checks on a new password after the length rules and the identity check, at `Register`, `ResetPassword`, `ChangePassword`, `CreateUser` and `EnsureAdmin`, never on login: `hibp.New(hibp.Config{})` refuses passwords found in data breaches through the Have I Been Pwned range API (only a five-character hash prefix is sent; an unreachable API lets the password through with a warning unless `FailClosed`), `denylist.New(...)` refuses your own words and fragments. Independently of any policy, a new password may not contain the account's email, its local part, its name or a word of either of at least `MinIdentityFragmentLen` (4) characters, accents folded (`auth.ErrPasswordDenied`); a three-letter name is deliberately not checked.
- **Argon2id** — `Hasher: argon2id.New(argon2id.Config{})` (package `auth/argon2id`) in place of `password.New(...)`. OWASP's first setting by default (19 MiB, 2 passes, 1 lane), PHC-format hashes, no 72-byte password cap (1024 bytes by default, `MaxPasswordBytes`), and `MaxConcurrent` bounds the hashes running at once because each takes `MemoryKiB` of RAM. It also verifies bcrypt hashes and reports them for rehash, so a user signing in with a bcrypt hash gets an Argon2id one without any migration. Size `MaxConcurrent × MemoryKiB` for the process. **v3 recommends Argon2id as the default hasher** (it is what the examples use); `password.New` (bcrypt) stays available and keeps verifying existing hashes. `Service.PasswordHashReport` counts how many accounts still hold each kind of hash (Argon2id, bcrypt, other), to watch the migration.
- **Trusted devices** — `TrustDevice` remembers a browser for the second factor (30-day `TrustedDeviceTTL`, migration 029), `TrustedDeviceLogin` finishes a pending 2FA with the cookie instead of a code, and `RevokeTrustedDevices` removes them. `identitygin` has the `__Host-trusted_device` cookie helpers and `TrustedDeviceRoutes` (`GET /trusted-devices`, `DELETE /trusted-devices/:id`).
- **`WithObserver(Observer)`** — optional, best-effort telemetry: `LoginObservation` (method, outcome, duration, 2FA), `RefreshObservation` (success, rotated, reuse, expired, invalid, failed) and `ImpersonationObservation` (start/end). Outcomes are typed and carry no email, IP or user id; a panicking observer is logged and cannot fail the request.
- **Hooks** (options on `New`) — `WithBeforeRegister`/`WithAfterRegister`, `WithBeforeLogin`/`WithAfterLogin`, `WithAfterResetPassword`, `WithBeforeDeleteAccount`/`WithAfterDeleteAccount`, `WithAfterSuspend` and the impersonation hooks. A Before hook's error aborts the use case before anything changes; an After hook runs once the change is made and cannot fail it (a panic is recovered and logged).

`auth.Config` (reached through `identity.Config.Auth`; optional ports through `identity.Config.AuthExtensions`) adds opt-in security options:

- **`BackupCodeLength`** — length of newly generated backup codes; zero means 16 characters (80 bits, shown as `xxxx-xxxx-xxxx-xxxx`). Old 8-character codes still validate. **`BackupCodeCount`** (`auth.Config`) is how many are issued; zero or negative keeps the default 10.
- **`BackupCodePepper`** (>= 32 bytes) — new backup codes are stored as `h2:` + HMAC-SHA256(pepper, code) instead of unsalted SHA-256; validation tries peppered, then legacy hashes. No migration (the column is text); codes stay valid until regenerated. **`BackupCodePeppers`** (version to key) and **`BackupCodePepperVersion`** add rotation: new codes are `h3:v<N>:`, a code under any version still in the map validates, and `h2:`/legacy stay readable. Keep an old version until its codes are used or regenerated — a one-way hash cannot be re-sealed.
- **`RequireCeremonyStore`** — WebAuthn `Begin*`/`Finish*` return `ErrCeremonyStoreRequired` unless a `CeremonyStore` is wired; `Service.Validate()` (run by `New`) reports it at startup.
- **`CeremonySigningKey`** (>= 32 bytes) — without a store, ceremonies carry an HMAC `Signature` and expiry; `Finish*` rejects tampered or expired state (`ErrCeremonyTampered`). `CeremonySigningKeys` (version to key) and `CeremonySigningKeyVersion` add rotation: a signature names its key, and `CeremonySigningKey` stays the key of unversioned signatures until they expire.
- **`SecretBox` key versions** — `totp.NewKeyringSecretBox(current, keys)` writes TOTP secrets as `enc:v<N>:` and reads any version still in the keyring (`enc:v1:` stays readable); `auth.TOTPSealer.Reseal` re-seals a stored secret with the current version, and an unknown or retired version fails closed with `auth.ErrUnknownKeyVersion`.

`FinishWebAuthnRegistrationFor` and `FinishWebAuthnLoginFor` (on `auth.Service` and `identity.Service`) reject a ceremony that belongs to another user (`ErrCeremonyUserMismatch`); they are the only finish methods.

### Security recommendations

- Configure a `CeremonyStore` (`identity.Config.AuthExtensions.CeremonyStore`) and set `RequireCeremonyStore`; if you cannot, set `CeremonySigningKey`. The unsigned caller-held ceremony mode is deprecated: it is replayable and lets the client downgrade `UserVerification`.
- Set `BackupCodePepper` (keep it in a secret manager, not the database) and have users regenerate their backup codes so old unsalted hashes disappear.
- Call `FinishWebAuthnRegistrationFor(ctx, authenticatedUserID, ...)` and `FinishWebAuthnLoginFor(ctx, expectedUserID, ...)`. `expectedUserID` may be empty only for discoverable (usernameless) logins.

`authjwt.NewChecked` also accepts `Issuer`, `Audience`, `NotBefore` and `Leeway`. `Leeway` applies to `exp`/`nbf` only; `iat` is never validated.

### Behaviour worth knowing


- `EnsureAdmin` is a no-op (nil, password not checked) for a verified account
  that already holds the admin role, so a password changed since first boot
  never fails a reboot. A repair (pending account, or admin role missing or
  unassigned) requires the password to match (`ErrAdminPasswordMismatch`) and
  never reactivates a suspended account (`ErrAdminAccountInactive`). Call it
  before serving traffic.
- `SuspendAccount`, `DeleteAccountFresh` and `AdminDeleteUser` revoke credentials
  first and write the status second, so a failed revocation is retryable;
  suspending a suspended account is idempotent.
- `DisableTOTPFresh` and `DeleteAccountFresh` authorize with the access token's
  `auth_time` instead of re-asking the password: validate the token, pass its
  claims, and handle `auth.ErrStaleSession` by asking the user to sign in again.
  `identity.Config.FreshSessionAge` (default 15 minutes, negative disables) sets
  the limit. `auth_time` is carried across refresh rotations.
- Password change/reset, email-change request/confirm, resend-verification and
  verify-email invalidate earlier unused one-time tokens (best-effort, needs
  an OTT store that supports revocation).
- `LinkEmailComposer.TokenInFragment` puts the token in the URL fragment;
  `LinkEmailComposer.Validate` (run by `New`) requires an http(s)
  `BaseURL`. Serve the frontend pages behind those links with
  `Referrer-Policy: no-referrer`.

### Known limitations


- Access tokens are not bound to sessions: a revoked session's access token
  stays valid until expiry plus `Leeway`, and `ValidateAccess` does not check
  the user's status.
- `Register` and `Login` reveal whether an account exists, by design.
- The password lockout is keyed by address **and client IP**: a distributed attacker, or one holding a large IPv6 prefix, gets one failure budget per address, so the account itself has no cross-address cap (2FA and the password policy are the remaining defences). With a spoofable client IP (no trusted proxies configured) the key is bypassable, and an empty `DeviceInfo.IP` falls back to the account-wide key, which anyone who knows the address can spend to lock the owner out.
- An email-change token confirms whichever address is pending at confirmation
  time, not the one it was mailed for.
- `New` nil-checks interfaces only; a typed nil pointer passes.
- **A tenant is not a token claim.** It comes from the pool row (ADR 0007 and 0009), so a call that has not resolved its
  pool cannot be tenant-scoped, and a token is valid only in the pool and application it names.
- **Isolation is against bugs, not against the operator.** The platform role bypasses every policy; a tenant that does
  not trust the operator, or another tenant, needs its own instance. `auth.Config` is per instance: there is no
  per-tenant configuration.
- **A tenant holds no database role.** Per-tenant scoping is `app.tenant_id` on the application role; a deployment that
  hands a tenant its own connection has left the model.

---

## Sign in with a magic link or an email code (optional)

Off unless `identity.WithEmailSignIn` is passed to `New`. Design: [email sign-in](docs/designs/2026-10-27-email-sign-in.md).

```go
svc, err := identity.New(deps, identity.WithEmailSignIn(identity.EmailSignInConfig{
    MagicLink: true, EmailCode: true,
    // Every one of these is optional; zero takes the default.
    MagicLinkTTL:         15 * time.Minute, // identity.DefaultMagicLinkTTL
    EmailCodeTTL:         10 * time.Minute, // identity.DefaultEmailCodeTTL
    EmailCodeLength:      6,                // identity.DefaultEmailCodeLength, 4 to 10
    EmailCodeMaxAttempts: 5,                // identity.DefaultEmailCodeMaxAttempts
}), identity.WithFlowLimit(identity.FlowMagicLink, perAddressLimiter))

err = svc.RequestMagicLink(ctx, email)                  // same success for every address
res, err := svc.FinishMagicLink(ctx, token, device)     // res.Pair, or NeedsTwoFA for a user with TOTP
err = svc.RequestEmailCode(ctx, email)
res, err = svc.FinishEmailCode(ctx, email, code, device)
```

A request mails a link or a code to an account that can sign in and answers the same success for every other address; `FlowMagicLink` and `FlowEmailCode` limit it per address before the lookup. A finish signs the user in as a first factor (TOTP still applies) and claims a pending user, clearing its password and sessions first. A code is salted per user and guessing is bounded per address: more than `EmailCodeMaxAttempts` wrong tries inside the `AttemptLimiter` window is `auth.ErrLockedOut` and revokes the code. Neither flow creates accounts. The composer needs the two sign-in messages (`SignInEmailComposer`: `DefaultEmailComposer` and `LinkEmailComposer` have them, the latter with `MagicLinkPath`). `Mailer.LastToken` reads the token or code in tests.

## Sign in with an external provider (optional)

Off unless `identity.WithOAuth` is passed to `New`. It needs `Deps.Accounts`, a `CeremonyStore` in `Config.AuthExtensions`, and, to keep provider tokens, a `SecretBox`. Decisions: [ADR 0004](docs/adr/0004-oauth-sign-in-trust-model.md); build: [design](docs/designs/2026-10-27-oauth-relying-party.md).

```go
google, err := oidc.New(ctx, oidc.Config{ID: "google", Issuer: "https://accounts.google.com",
    ClientID: id, ClientSecret: secret})
svc, err := identity.New(deps, identity.WithOAuth(identity.OAuthConfig{
    RedirectURL:    "https://app.example.com/auth/callback/{provider}",
    Providers:      []auth.OAuthProvider{google},
    TrustedOrigins: []string{"https://app.example.com"},
    // AllowSignUp: true, // off by default: a provider identity with no account is refused
}))

begin, err := svc.BeginOAuth(ctx, "google", "/dashboard") // redirect to begin.URL; keep begin.Binding in a short-lived SameSite=Lax cookie
out, err := svc.FinishOAuth(ctx, "google", code, state, binding, device) // out.Result is the sign-in, out.ReturnTo the destination
```

The `state` is a single-use, server-held ceremony; the binding token ties the callback to the browser that started it; the return URL is a relative path or an exact trusted origin, checked when the flow begins. A provider-verified email links to an active user, a pending user is claimed (its password and sessions cleared first), and an unverified or missing email stops at `auth.ErrOAuthAccountNotLinked`. A provider login is a first factor: a user with TOTP gets `NeedsTwoFA`. `identitytest.NewOAuthProvider` and `OAuthRoundTrip` test the flow without a network. Routes and the binding cookie belong to the HTTP adapter.

A signed-in user manages providers with `BeginOAuthLink(ctx, claims, provider, returnTo)` (a fresh session is required; the same `FinishOAuth` finishes it and signs nobody in, `OAuthOutcome.Link`), `LinkedAccounts(ctx, userID)` and `UnlinkAccount(ctx, claims, accountID)`. An identity linked to another user is `auth.ErrAccountAlreadyLinked` and never moves. Removing the last way in, by unlinking or by deleting the last passkey, is `auth.ErrLastSignInMethod`; `auth.SignInMethods.Total()` counts the password, the passkeys and the linked accounts. Erasing an account removes its linked accounts first.

## Personal Access Tokens (optional)

Wire the Postgres store into `identity.Config` and the PAT use cases light up; leave `PATs` nil and they return `identity.ErrPATsNotConfigured`.

```go
deps := identity.Deps{ /* the ports from the quick start */ }
deps.Config.PATs = patpg.NewStore(identityDB) // pat/postgres
deps.Config.PATPrefix = "myapp_"              // optional, defaults to "pat_"

identityApp, err := identity.New(deps)

created, _ := identityApp.CreatePAT(ctx, userID, "ci", nil) // created.Raw is shown once
claims, err := identityApp.AuthenticatePAT(ctx, rawBearer)  // same auth.Claims as a cookie
```

HTTP handlers and middleware stay in the consuming app. See [docs/designs/2026-09-28-personal-access-tokens.md](docs/designs/2026-09-28-personal-access-tokens.md).

## Development

`email` (`go.ralva.dev/lib/email`) is a published module, so a plain `go build` resolves it like any other dependency; set `GOPRIVATE` for the `ralvarezdev` modules if they are not public. To develop against a local checkout of `lib/email` (or another sibling module), use a `go.work`, which is never committed:

```bash
cd ~/dev
go work init
go work use ./identity ./email ./yourapp
```

Tasks (test, lint, migrate, sqlc generate, diagrams) are defined in `Taskfile.yml`, with tool versions pinned in `mise.toml`. The Mermaid sources live in [`docs/diagrams/`](docs/diagrams); `task diagrams` writes them into the README and the guides through the [`repokit`](https://github.com/ralvarezdev/repokit) `diagrams` tool (pinned with a `tool` directive), `task diagrams:check` (part of `task check`) fails when a block drifts, and `task diagrams:render` renders every source with mermaid-cli (needs `npx` and a Chrome for puppeteer). The full architecture specification is in [`docs/designs/2026-06-19-identity-architecture-spec.md`](docs/designs/2026-06-19-identity-architecture-spec.md).

## Related repositories

- `gin` (`go.ralva.dev/identity/gin`) — Gin adapter for identity (in this repository).
- [`connect-auth`](https://github.com/ralvarezdev/connect-auth) — Connect (RPC) implementation of the microservice.

## Acknowledgements

The design of the authentication flows was compared with [Better Auth](https://www.better-auth.com) 1.7.x; the comparison and what was adopted, extended or left out are in [the review](docs/reviews/2026-10-26-better-auth-comparison.md).

## License

MIT.
