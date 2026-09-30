# Changelog

All notable changes to this module are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the module adheres
to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `app.NewFromDeps(app.Deps)`: named-field constructor that returns
  `app.ErrMissingDependency` (naming the field) instead of panicking on first
  use. New `app.AuthStore` groups the eight auth store ports; one
  `*auth/postgres.Store` satisfies it. `app.New` is unchanged.
- `app.Config.ProtectLastAdmin` (default off): `DeleteRole` and
  `RemoveRoleFromUser` refuse with `app.ErrLastAdmin` to leave the admin role
  without a member. Optional `app.RoleMemberCounter` on the `UserRoleStore`
  makes the check a single query; without it the active users are scanned.
- `app.Config.AsyncMail`, `MailErrorHook`, `AsyncMailTimeout`,
  `AsyncMailWorkers` and `App.WaitMail`: send password-reset and
  resend-verification mail from a bounded background job, removing the
  account-existence timing difference. Off by default.
- `app.Config.PATMaxTTL` and `app.ErrPATTTLExceeded` (wraps
  `pat.ErrInvalidExpiry`): cap personal access token lifetime at creation. Zero
  keeps tokens unlimited.
- `user.FieldUpdater`: optional store capability of targeted single-field
  writes (password hash, name, status compare-and-set, TOTP, pending email).
  `user/postgres.Store` implements it with dedicated queries; `user.Service`
  uses it automatically and falls back to read-modify-write otherwise. New
  `user.ErrStateConflict`, `user.ErrNoPendingEmail` and `user.PasswordSwapper`.
- `auth/jwt.NewChecked(jwt.Config)`: requires a signing secret of at least 32
  bytes (`jwt.ErrWeakSecret`) and can set `iss`, `aud`, `nbf` and a clock-skew
  leeway. `jwt.New` is unchanged.
- `app.DefaultVerifyPath`, `DefaultResetPath`, `DefaultEmailChangePath`:
  `LinkEmailComposer` falls back to them when a path is empty instead of
  producing `BaseURL?token=`.
- Tests for registration, email verification, password reset, email change,
  TOTP, `EnsureAdmin`, RBAC, the user state machine and JWT validation.

### Changed

- `EnsureAdmin` on an existing account now still creates the admin role if
  missing, assigns it when not held, and verifies a still-pending account. It
  also invalidates the user's permission cache when it assigns the role.
- `LinkEmailComposer` builds links with `net/url` (token query-escaped) and
  HTML-escapes the HTML body instead of using `%q`.
- Login password rehash uses a compare-and-swap write and first re-verifies the
  password against the current hash, so it can no longer overwrite a concurrent
  password change, suspension or TOTP change.
- `AdminDeleteUser` revokes personal access tokens as well as sessions.
- `RequestEmailChange` validates the new address before recording it.

### Fixed

- `user.User.Activate` only accepts a pending user and `Reactivate` only a
  suspended one. Previously a verification token could lift a suspension
  (`MarkVerified` on a suspended account succeeded) and `Reactivate` could
  activate a pending account.
- `auth/jwt` now pins parsing to HS256 (HS384/HS512 tokens signed with the same
  secret are rejected) and requires an `exp` claim. Tokens issued by this
  package are unaffected.
- `ConfirmEmailChange` with no pending change now returns the sentinel
  `user.ErrNoPendingEmail` (same message).
- README: `email` is a published module and no longer needs a `go.work`.

### Known limitations

- Earlier unused email-change tokens are not invalidated when a new one is
  issued; `auth.OTTStore` has no revoke-by-user operation yet.

## [1.7.2] - 2026-09-30

### Changed

- Require Go 1.27.1 and golangci-lint 2.14.0.

## [1.7.1] - 2026-09-30

### Changed

- Use pgkit v0.6.0 (`pgerr`, `RunInTx`, nullable helpers) in the Postgres
  stores.
- Make the golangci-lint configuration valid against the v2 schema.

## [1.7.0] - 2026-09-30

### Added

- `ListSessions` and `ChangePassword` take the caller's raw refresh token;
  `ChangePassword` keeps that session alive through the optional
  `auth.OtherSessionTerminator`.
- `auth.HashToken` is exported.
- Passwords are re-hashed on login when the hasher reports a stale hash.
- Migration 016 adds `refresh_tokens.last_used_at` for the session last-used
  time. Consumers must run it through `migrate.Up`.

### Changed

- `SaveBackupCodes` replaces earlier codes; `MarkOTTUsed` and
  `MarkBackupCodeUsed` report lost races (`ErrTokenUsed`,
  `ErrBackupCodeInvalid`).
- Unique violations are mapped in the user store's `Update`.
- Bump pgkit to v0.5.0; fix the JWT doc and README quick start.

### Removed

- The unused go-redis `auth/cache` package.

[Unreleased]: https://github.com/ralvarezdev/identity/compare/v1.7.2...HEAD
[1.7.2]: https://github.com/ralvarezdev/identity/compare/v1.7.1...v1.7.2
[1.7.1]: https://github.com/ralvarezdev/identity/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/ralvarezdev/identity/compare/v1.6.4...v1.7.0
