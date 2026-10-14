# identity

A reusable Go module owning a single bounded context: who a user is and how they prove it. It covers user accounts, authentication, sessions, TOTP/2FA, WebAuthn and RBAC. The gin adapter lives in [`identitygin`](https://github.com/ralvarezdev/identitygin).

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
- **`auth/`** — token lifecycle, session management, TOTP/2FA, RBAC, all driven ports.
- **`pat/`** — Personal Access Tokens: long-lived Bearer credentials that resolve to the same `auth.Claims` as a cookie session.
- **the module root (`package identity`)** — cross-domain use cases (Register, Login, ResetPassword, CreatePAT, AuthenticatePAT, ...), built with `identity.New` or `identity.NewFromDeps`.
- **`tokenhash/`** — the digest persisted for a bearer secret (`tokenhash.Sum`).
- **`migrate/`** — the schema migrations.

## Quick start (in-process)

`identity.NewFromDeps` builds the auth service itself from the individual ports, so
you wire adapters once and hand them over in one `identity.Deps`. It returns an
error naming the first nil dependency instead of panicking on first use. The
snippet below assumes `pool` (`*pgxpool.Pool`), `vk` (`valkey.Client`) and
`mailer` (`email.Mailer`) already exist; error handling is elided.

```go
import (
    "golang.org/x/crypto/bcrypt"

    "github.com/ralvarezdev/identity/v2/app"
    "github.com/ralvarezdev/identity/v2/auth"
    authvalkey "github.com/ralvarezdev/identity/v2/auth/valkey"
    authjwt "github.com/ralvarezdev/identity/v2/auth/jwt"
    "github.com/ralvarezdev/identity/v2/auth/password"
    authpg "github.com/ralvarezdev/identity/v2/auth/postgres"
    authtotp "github.com/ralvarezdev/identity/v2/auth/totp"
    authwebauthn "github.com/ralvarezdev/identity/v2/auth/webauthn"
    "github.com/ralvarezdev/identity/v2/migrate"
    "github.com/ralvarezdev/identity/v2/user"
    userpg "github.com/ralvarezdev/identity/v2/user/postgres"
)

// Apply identity's schema first (see identity/migrate), then wire the ports.
webAuthn, _ := authwebauthn.New(authwebauthn.Config{
    RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"},
})
issuer, _ := authjwt.NewChecked(authjwt.Config{ // rejects a secret under 32 bytes
    Secret: jwtSecret, AccessTTL: 15 * time.Minute, RefreshTTL: 30 * 24 * time.Hour,
})

identityApp, err := identity.NewFromDeps(identity.Deps{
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

`identity.New` still takes the same ports as eighteen positional arguments and does
not nil-check them.

Session endpoints take the caller's **raw refresh token** (the cookie value),
never a hash: `identityApp.ListSessions(ctx, userID, rawRefresh)` marks the
caller's own session, and `identityApp.ChangePassword(..., rawRefresh)` keeps
that session alive while revoking the rest. `tokenhash.Sum` is exported for
consumers that need to look a token up by hash themselves.

## Hardening options

All off by default, so zero-value config behaves as before.

`identity.Config` fields:

- **`ProtectLastAdmin`** — `DeleteRole`, `RemoveRoleFromUser`, `SuspendAccount`, `DeleteAccount` and `AdminDeleteUser` refuse to leave the admin role without an active member (`ErrLastAdmin`); best-effort, a read before the write can race.
- **`AsyncMail`** (+ `MailErrorHook`, `AsyncMailWorkers`, `AsyncMailQueue`, `AsyncMailTimeout`) — password-reset and resend mail runs in the background so latency does not reveal whether an account exists. The queue is bounded and non-blocking: when full the job is dropped, reported to the hook as `ErrMailQueueFull`, and the caller still gets nil; panics in the mailer or hook are contained; call `WaitMail` on shutdown.
- **`PATMaxTTL`** — personal access tokens must expire within this duration (`ErrPATTTLExceeded`).

`auth.Config` (reached through `identity.Config.Auth`; optional ports through `identity.Config.AuthExtensions`) adds opt-in security options:

- **`BackupCodeLength`** — length of newly generated backup codes; zero means 16 characters (80 bits, shown as `xxxx-xxxx-xxxx-xxxx`). Old 8-character codes still validate.
- **`BackupCodePepper`** (>= 32 bytes) — new backup codes are stored as `h2:` + HMAC-SHA256(pepper, code) instead of unsalted SHA-256; validation tries peppered, then legacy hashes. No migration (the column is text); codes stay valid until regenerated.
- **`RequireCeremonyStore`** — WebAuthn `Begin*`/`Finish*` return `ErrCeremonyStoreRequired` unless a `CeremonyStore` is wired; `Service.Validate()` (run by `NewFromDeps`) reports it at startup.
- **`CeremonySigningKey`** (>= 32 bytes) — without a store, ceremonies carry an HMAC `Signature` and expiry; `Finish*` rejects tampered or expired state (`ErrCeremonyTampered`).

`FinishWebAuthnRegistrationFor` and `FinishWebAuthnLoginFor` (on `auth.Service` and `identity.Service`) additionally reject a ceremony that belongs to another user (`ErrCeremonyUserMismatch`); the old `FinishWebAuthn*` methods are deprecated.

### Security recommendations

- Configure a `CeremonyStore` (`identity.Config.AuthExtensions.CeremonyStore`) and set `RequireCeremonyStore`; if you cannot, set `CeremonySigningKey`. The unsigned caller-held ceremony mode is deprecated: it is replayable and lets the client downgrade `UserVerification`.
- Set `BackupCodePepper` (keep it in a secret manager, not the database) and have users regenerate their backup codes so old unsalted hashes disappear.
- Call `FinishWebAuthnRegistrationFor(ctx, authenticatedUserID, ...)` and `FinishWebAuthnLoginFor(ctx, expectedUserID, ...)` instead of the old methods. `expectedUserID` may be empty only for discoverable (usernameless) logins.

`authjwt.NewChecked` also accepts `Issuer`, `Audience`, `NotBefore` and `Leeway` (`authjwt.New` is deprecated). `Leeway` applies to `exp`/`nbf` only; `iat` is never validated.

### Behaviour worth knowing


- `EnsureAdmin` is a no-op (nil, password not checked) for a verified account
  that already holds the admin role, so a password changed since first boot
  never fails a reboot. A repair (pending account, or admin role missing or
  unassigned) requires the password to match (`ErrAdminPasswordMismatch`) and
  never reactivates a suspended account (`ErrAdminAccountInactive`). Call it
  before serving traffic.
- `SuspendAccount`, `DeleteAccount` and `AdminDeleteUser` revoke credentials
  first and write the status second, so a failed revocation is retryable;
  suspending a suspended account is idempotent.
- Password change/reset, email-change request/confirm, resend-verification and
  verify-email invalidate earlier unused one-time tokens (best-effort, needs
  an OTT store that supports revocation).
- `LinkEmailComposer.TokenInFragment` puts the token in the URL fragment;
  `LinkEmailComposer.Validate` (run by `NewFromDeps`) requires an http(s)
  `BaseURL`. Serve the frontend pages behind those links with
  `Referrer-Policy: no-referrer`.

### Known limitations


- Access tokens are not bound to sessions: a revoked session's access token
  stays valid until expiry plus `Leeway`, and `ValidateAccess` does not check
  the user's status.
- `Register` and `Login` reveal whether an account exists, by design.
- An email-change token confirms whichever address is pending at confirmation
  time, not the one it was mailed for.
- `NewFromDeps` nil-checks interfaces only; a typed nil pointer passes.

---

## Personal Access Tokens (optional)

Wire the Postgres store into `identity.Config` and the PAT use cases light up; leave `PATs` nil and they return `identity.ErrPATsNotConfigured`.

```go
identityApp := identity.New(/* … */, identity.Config{
    PATs:      patpg.NewStore(identityDB), // pat/postgres
    PATPrefix: "myapp_",                   // optional, defaults to "pat_"
})

created, _ := identityApp.CreatePAT(ctx, userID, "ci", nil) // created.Raw is shown once
claims, err := identityApp.AuthenticatePAT(ctx, rawBearer)  // same auth.Claims as a cookie
```

HTTP handlers and middleware stay in the consuming app. See [docs/2026-09-28-personal-access-tokens.md](docs/2026-09-28-personal-access-tokens.md).

## Development

`email` (`github.com/ralvarezdev/email`) is a published module, so a plain `go build` resolves it like any other dependency; set `GOPRIVATE` for the `ralvarezdev` modules if they are not public. To develop against a local checkout of `email` (or another sibling module), use a `go.work`, which is never committed:

```bash
cd ~/dev
go work init
go work use ./identity ./email ./yourapp
```

Tasks (test, lint, migrate, sqlc generate) are defined in `Taskfile.yml`, with tool versions pinned in `mise.toml`. The full architecture specification is in [`docs/2026-07-01-spec.md`](docs/2026-07-01-spec.md).

## Related repositories

- [`identitygin`](https://github.com/ralvarezdev/identitygin) — Gin adapter for identity.
- [`connect-auth`](https://github.com/ralvarezdev/connect-auth) — Connect (RPC) implementation of the microservice.

## License

MIT.
