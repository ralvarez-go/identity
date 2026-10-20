---
status: active
project: identity
date: 2026-07-04
related: [designs/2026-06-19-identity-architecture-spec.md, guides/webauthn-passkeys.md, archive/2026-07-04-webplatform-repo-spec.md]
---

# WebAuthn / Biometric Login — Extension Spec for `identity`

> Status: **implemented** (`auth/webauthn.go`, `auth/webauthn/adapter.go`,
> `migrations/005_add_webauthn_credentials.sql`, `app/webauthn.go`). This
> document is the as-built record, following the same ports-and-adapters
> shape as the existing TOTP/2FA slice. It differs in a few places from the
> original proposal — those differences and why are called out inline.

---

## 1. Why this lives partially in `identity`, not entirely in a separate repo

`identity` already owns *every* authentication mechanism in this codebase —
password + bcrypt (`auth/password/`), TOTP/2FA (`auth/totp/`), token issuance
(`auth/jwt/`). WebAuthn/passkeys is another authentication mechanism, not a
new bounded context, so by the repo's own principle (§1.3 of
[2026-07-01-spec.md](2026-06-19-identity-architecture-spec.md): "vertical slices... self-contained")
it lives alongside TOTP inside the `auth` domain slice.

What does **not** live here:

- **Browser/JS integration** (`navigator.credentials.create/get`, service
  worker registration, permission-prompt UX). `identity` is a Go library with
  no HTTP layer of its own (per §1: "a library first, not a service") — it
  has never owned a frontend, and WebAuthn doesn't change that.
- **HTTP transport** (`POST /auth/webauthn/register/options`, etc.). Same
  reason: routing and JSON marshaling are the consuming app's job, same as
  every other `identity` capability today.
- **General WebAuthn/FIDO2 protocol explanation** (why browsers can't touch
  raw biometric data, ceremony diagrams, browser/OS support matrix). It's
  reusable across any project, not specific to this domain model, so it's
  kept as its own file rather than folded into this spec — see
  [2026-07-04-webauthn-passkeys.md](../guides/webauthn-passkeys.md). (It
  briefly lived in a sibling `webplatform` repo alongside a PWA push-
  notification guide; that repo was refocused into
  [`webpush`](../../../webpush) — a real Go module, not a docs repo — once it
  became clear push notifications, not a generic guides collection, was the
  actual goal. The WebAuthn guide moved back here since it has nowhere else
  to live now. See
  [2026-07-04-webplatform-repo-spec.md](../archive/2026-07-04-webplatform-repo-spec.md)
  for that superseded plan.)

So the split is: **identity owns ceremony verification and credential
storage as Go ports/adapters; the app wires HTTP + frontend on top.**

## 2. Where the ceremony logic actually lives — corrected from the proposal

The original draft of this spec put `BeginRegistration`/`FinishRegistration`/
`BeginLogin`/`FinishLogin` in `app/webauthn.go`, mirroring `app/totp.go`.
Building it surfaced that TOTP's split doesn't apply here:

- TOTP's app-layer orchestration exists because the TOTP *secret* is a column
  on `user.User` (`SetTOTPSecret`/`EnableTOTP`/`ClearTOTP`) — genuinely
  cross-domain state.
- WebAuthn credentials are their own Postgres table, owned entirely by
  `auth` (like `AccessTokenStore`/`RefreshTokenStore`). Login-by-email
  resolution already happens inside `auth.Service` via the `lookup` field
  (`Authenticate` does the same thing). Nothing about the ceremony itself
  needs to reach into `user`.

So `CredentialStore` and `WebAuthnPort` are ports directly on `auth.Service`
(§4 layout — "the heart of decisions"), and the four ceremony methods are on
`Authenticator`, not `app.App`. The **only** cross-domain touch is
registration's display name (the account's email, for the platform
authenticator's prompt) — that's the one sliver `app/webauthn.go` handles,
by fetching the user and delegating. See §6, §11 of
[2026-07-01-spec.md](2026-06-19-identity-architecture-spec.md) decision #11.

## 3. Domain additions (`auth/webauthn.go`)

```go
// Credential is one registered WebAuthn authenticator (a Face ID/Touch ID/
// Windows Hello enrollment, or a hardware key) bound to a user. ID is the
// credential ID assigned by the authenticator (base64url-encoded), globally
// unique per the FIDO2 spec — it is used directly as the store's lookup key,
// no separate surrogate key is needed.
type Credential struct {
	CreatedAt       time.Time
	ID              string
	UserID          string
	AttestationType string
	PublicKey       []byte
	Transports      []string
	SignCount       uint32
}

// RegistrationCeremony and LoginCeremony carry the state that must survive
// between the "begin" and "finish" round trips. State is an opaque blob the
// WebAuthnPort adapter defines and round-trips — ports and callers never
// inspect it, only persist and return it unchanged between the two calls.
type RegistrationCeremony struct {
	UserID string
	State  []byte
}

type LoginCeremony struct {
	UserID string
	State  []byte
}
```

**Correction from the proposal:** the original draft modeled the ceremony as
`{UserID, Challenge []byte, Expires time.Time}`. That's insufficient —
go-webauthn's `webauthn.SessionData` (what must actually round-trip between
Begin and Finish) carries the challenge, expiry, allowed-credential IDs, user
verification requirements, and more. Reimplementing a slimmed-down version in
the domain would either leak the library's types into `auth` (violating
"domain files import no infrastructure") or silently drop fields the library
needs to verify correctly. An opaque `State []byte` — the adapter's own
`json.Marshal(sessionData)` — is both simpler and actually correct.

Sentinel errors live in the single `var` block in `auth.go` (not a second one
in `webauthn.go`), matching every other file in this slice:

```go
ErrCredentialNotFound = errors.New("auth: webauthn credential not found")
// ErrWebAuthnVerificationFailed covers every way a ceremony can fail to
// verify: expired/mismatched state, invalid attestation/assertion. Callers
// map it to a single 400/401 — the FIDO2-level distinction isn't actionable
// for the end user.
ErrWebAuthnVerificationFailed = errors.New("auth: webauthn ceremony verification failed")
```

## 4. Ports (`auth/webauthn.go`)

```go
// CredentialStore persists registered WebAuthn credentials. Postgres-backed,
// same as AccessTokenStore/RefreshTokenStore.
type CredentialStore interface {
	SaveCredential(ctx context.Context, c Credential) error
	FindCredentialsByUserID(ctx context.Context, userID string) ([]Credential, error)
	UpdateCredentialSignCount(ctx context.Context, credentialID string, count uint32) error
	// DeleteCredential is scoped to userID so a caller can never delete
	// another user's credential by guessing its ID.
	DeleteCredential(ctx context.Context, userID, credentialID string) error
}

// WebAuthnPort performs the FIDO2 ceremony cryptography. The mechanism —
// which library, which relying-party config — is entirely an adapter
// concern, same pattern as TokenIssuer and TOTPPort.
type WebAuthnPort interface {
	BeginRegistration(userID, userName, userDisplayName string, existing []Credential) (options []byte, ceremony RegistrationCeremony, err error)
	FinishRegistration(ceremony RegistrationCeremony, attestationResponse []byte) (Credential, error)
	BeginLogin(userID string, credentials []Credential) (options []byte, ceremony LoginCeremony, err error)
	FinishLogin(ceremony LoginCeremony, credentials []Credential, assertionResponse []byte) (credentialID string, newSignCount uint32, err error)
}
```

`options`/`*Response` are opaque JSON (`[]byte`) — `identity` does not depend
on any WebAuthn library's Go types in its domain interfaces.

Note there's no separate `FindCredentialByID` in the port: every caller that
needs one credential already has the full list in hand (`Service` always
fetches by `userID` first), so a second lookup method would be dead weight.

## 5. Adapter (`auth/webauthn/adapter.go`)

Wraps `github.com/go-webauthn/webauthn` v0.17. Key implementation notes:

- `Config{RPID, RPDisplayName, RPOrigins}` — supplied by the consuming app,
  which owns Viper/env config; identity only accepts plain values, same as
  `auth/jwt.NewIssuer` taking a secret string. Local dev: `RPID: "localhost"`
  works without TLS since browsers treat `localhost` as a secure context.
- An unexported `ceremonyUser` implements the library's `webauthn.User`
  interface (`WebAuthnID/Name/DisplayName/Credentials`) for the duration of
  one call — it's never persisted; `auth.Credential` is the persisted shape.
- `BeginRegistration` passes `webauthn.WithExclusions(...)` built from the
  caller's existing credentials, so a user can't re-register the same
  authenticator.
- Registration and login both round-trip `webauthn.SessionData` as
  `ceremony.State` (JSON), and reconstruct the library's `webauthn.Credential`
  — including the **current stored `SignCount`** — from `auth.Credential` on
  every call, since `ValidateLogin` uses it to detect a cloned authenticator.
- Credential IDs cross the domain boundary as base64url strings
  (`encoding/base64`, `RawURLEncoding`); the library's own `[]byte` form
  never leaves the adapter.
- `protocol.ParseCredentialCreationResponseBytes` /
  `ParseCredentialRequestResponseBytes` parse the raw JSON body directly —
  no `*http.Request` wrapping needed, keeping the port transport-agnostic.

## 6. Postgres adapter (`auth/postgres/store.go`, migration 005)

```sql
CREATE TABLE webauthn_credentials (
    id               text        PRIMARY KEY,
    user_id          uuid        NOT NULL,
    public_key       bytea       NOT NULL,
    attestation_type text        NOT NULL DEFAULT '',
    transports       text        NOT NULL DEFAULT '',
    sign_count       bigint      NOT NULL DEFAULT 0,
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX webauthn_credentials_user_idx ON webauthn_credentials (user_id);
```

**Corrections from the proposal:**

- `id` is `text`, not `uuid`. Unlike every other table in this repo, the
  primary key here isn't app-generated — it's the WebAuthn credential ID
  handed back by the authenticator, already globally unique per the FIDO2
  spec. Adding a synthetic UUID surrogate on top would be pure ceremony
  (nothing else ever needs to `JOIN` on it).
- No `deleted_at`. None of the sibling auth tables
  (`access_tokens`/`refresh_tokens`/`one_time_tokens`/`backup_codes`) soft-
  delete either — `DeleteCredential` is a hard `DELETE`, consistent with
  `DeleteAllBackupCodes`.
- `transports text` (comma-joined in Go), not `text[]`. `[]string` is a
  small, order-insensitive field with no query filtering need — a Postgres
  array would need an sqlc override for no real benefit here.
- No FK to `users(id)`, matching every other auth table — auth and user data
  are reachable only through separate Postgres roles/pools (spec §8), so auth
  tables never FK into user tables.

`CredentialStore` is implemented on the existing `auth/postgres.Store` type,
not a new adapter type, same as `OTTStore`/`BackupCodeStore`.

## 7. Application layer (`app/webauthn.go`)

Much thinner than originally proposed — see §2. The only method that touches
`user` is registration (for the email/display name); everything else is a
direct pass-through to `auth.Authenticator`, the same pattern already used by
`app/authentication.go` for `Login`/`Logout`/`ListSessions`/etc:

```go
func (a *App) BeginWebAuthnRegistration(ctx context.Context, userID string) ([]byte, auth.RegistrationCeremony, error)
func (a *App) FinishWebAuthnRegistration(ctx context.Context, ceremony auth.RegistrationCeremony, attestationResponse []byte) error
func (a *App) ListWebAuthnCredentials(ctx context.Context, userID string) ([]auth.Credential, error)
func (a *App) DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error
func (a *App) BeginWebAuthnLogin(ctx context.Context, emailAddr string) ([]byte, auth.LoginCeremony, error)
func (a *App) FinishWebAuthnLogin(ctx context.Context, ceremony auth.LoginCeremony, assertionResponse []byte, device auth.DeviceInfo) (auth.AuthResult, error)
```

`FinishWebAuthnLogin` ends by calling the same `IssueTokenPair` path password
login uses — WebAuthn only replaces *how* the user proves identity.

## 8. What the consuming app still has to build

None of this is `identity`'s job, and none of it belongs in this repo:

- HTTP handlers exposing the six `app.*WebAuthn*` methods as REST/RPC
  endpoints, including persisting `RegistrationCeremony`/`LoginCeremony`
  between the begin/finish calls (session, short-lived cache — identity
  doesn't prescribe how).
- Frontend: `navigator.credentials.create/get` calls, biometric-prompt UX,
  storing/reading the resulting JWT the same way the password flow does.
- Deciding *when* to offer biometric login (settings toggle vs. login-page
  option) — a product decision, not a library concern.

For the protocol background (why WebAuthn is the only path to biometrics on
the web, ceremony diagrams, browser/OS support matrix) see
[2026-07-04-webauthn-passkeys.md](../guides/webauthn-passkeys.md) — this
spec deliberately does not repeat that material.

## 9. Dependency footprint

Adds `github.com/go-webauthn/webauthn` (currently v0.17.4) and its
transitive tree via `go mod tidy`. Confined to `auth/webauthn/adapter.go` —
`go.mod`/`go.sum` are the only other diffs; no other package imports it.
