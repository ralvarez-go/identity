# identity

A reusable Go module owning a single bounded context: **who a user is and how they prove it** — user accounts, authentication, sessions, TOTP/2FA, and RBAC.

## Core principles

1. **Code reuse is a packaging problem, not a topology problem.** Shared module, not microservices.
2. **Ports and adapters (hexagonal).** Each domain exposes narrow Go interfaces. Infrastructure lives in adapter subpackages that implement them. The domain depends on nothing concrete.
3. **Vertical slices.** Each domain (`user`, `auth`) is self-contained — extracting it to its own repo is a folder move, not a refactor.
4. **The domain imports no infrastructure.** Domain `.go` files import no driver, no crypto library, no generated proto code. Dependency direction is always `adapter → domain`.
5. **Coarse, serializable boundaries.** Ports speak in plain data and are network-ready for free.
6. **Apps reach identity data only through identity's interface** — enforced at the Postgres level by separate roles + connection pools (§8 of the spec).

## Slices

| Package | Owns |
|---|---|
| `user/` | User entity, email VO, account lifecycle (`pending → active → suspended → deleted`) |
| `auth/` | Token lifecycle, session management, TOTP/2FA, RBAC, all driven ports |
| `pat/` | Personal Access Tokens: long-lived Bearer credentials that resolve to the same `auth.Claims` as a cookie session |
| `app/` | Cross-domain use cases (Register, Login, ResetPassword, CreatePAT, AuthenticatePAT, …) |
| `internal/acl/` | Anti-corruption layer adapting `user.UserService` → `auth.UserLookup` |

## Quick start (in-process)

`app.New` builds the auth service itself from the individual ports, so you
wire adapters once and hand them to `app.New`. The snippet below assumes
`pool` (`*pgxpool.Pool`), `vk` (`valkey.Client`) and `mailer` (`email.Mailer`)
already exist; error handling is elided.

```go
import (
    "github.com/ralvarezdev/identity/app"
    "github.com/ralvarezdev/identity/auth"
    authvalkey "github.com/ralvarezdev/identity/auth/cache/valkey"
    authjwt "github.com/ralvarezdev/identity/auth/jwt"
    "github.com/ralvarezdev/identity/auth/password"
    authpg "github.com/ralvarezdev/identity/auth/postgres"
    authtotp "github.com/ralvarezdev/identity/auth/totp"
    authwebauthn "github.com/ralvarezdev/identity/auth/webauthn"
    "github.com/ralvarezdev/identity/migrate"
    "github.com/ralvarezdev/identity/user"
    userpg "github.com/ralvarezdev/identity/user/postgres"
)

// Apply identity's schema first (see identity/migrate), then wire the ports.
pgStore := authpg.NewStore(pool) // one *Store satisfies all eight auth store ports
userSvc := user.NewService(userpg.NewStore(pool))
webAuthn, _ := authwebauthn.New(authwebauthn.Config{
    RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"},
})

identityApp := app.New(
    userSvc,
    pgStore, pgStore, pgStore, pgStore, // AccessToken, Refresh, OTT, BackupCode stores
    pgStore, pgStore, pgStore,          // Role, UserRole, Permission stores
    authvalkey.NewPermCache(vk),        // PermCachePort
    authvalkey.NewPreAuth(vk),          // PreAuthStore
    authjwt.New(jwtSecret, accessTTL, refreshTTL),
    password.New(bcrypt.DefaultCost),
    authvalkey.NewThrottle(vk, 10, 15*time.Minute),
    authtotp.New(),
    pgStore,                            // CredentialStore
    webAuthn,
    mailer,
    app.Config{Auth: auth.Config{PreAuthTTL: 5 * time.Minute, PermCacheTTL: time.Minute, PasswordMinLen: 12}},
)
```

Session endpoints take the caller's **raw refresh token** (the cookie value),
never a hash: `identityApp.ListSessions(ctx, userID, rawRefresh)` marks the
caller's own session, and `identityApp.ChangePassword(..., rawRefresh)` keeps
that session alive while revoking the rest. `auth.HashToken` is exported for
consumers that need to look a token up by hash themselves.

## Personal Access Tokens (optional)

Wire the Postgres store into `app.Config` and the PAT use cases light up; leave `PATs` nil and they return `app.ErrPATsNotConfigured`.

```go
identityApp := identityapp.New(/* … */, identityapp.Config{
    PATs:      patpg.NewStore(identityDB), // pat/postgres
    PATPrefix: "myapp_",                   // optional, defaults to "pat_"
})

created, _ := identityApp.CreatePAT(ctx, userID, "ci", nil) // created.Raw is shown once
claims, err := identityApp.AuthenticatePAT(ctx, rawBearer)  // same auth.Claims as a cookie
```

HTTP handlers and middleware stay in the consuming app. See [docs/2026-09-28-personal-access-tokens.md](docs/2026-09-28-personal-access-tokens.md).

## Local development

Use `go.work` (never committed) to develop against a local `email` checkout:

```bash
cd ~/dev
go work init
go work use ./identity ./email ./yourapp
```

The `email` module (`github.com/ralvarezdev/email`) is a required external dependency — publish it or wire it via `go.work` before building.

## Spec

See [docs/2026-07-01-spec.md](docs/2026-07-01-spec.md) for the full architecture specification.
