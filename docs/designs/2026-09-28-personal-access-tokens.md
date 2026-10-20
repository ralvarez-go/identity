---
status: active
project: identity
date: 2026-09-28
related: []
---

# Personal Access Tokens (`pat/`)

**Status:** implemented, unreleased (targets v1.5.0 — additive, minor bump).

PATs are long-lived Bearer credentials for non-browser callers. They resolve to
the same `auth.Claims{UserID}` a cookie session produces, so downstream authz is
unchanged. They began life in finance-platform (`backend/domain/pat`) and moved
here so finance-platform and ralvagym share one implementation.

## Design

- **Raw token shown once.** `CreatePAT` returns it in `CreatedPAT.Raw`; only its
  SHA-256 hex hash (`token_hash`) and a 12-char display prefix (`token_prefix`)
  are stored. A leaked dump cannot be replayed.
- **Hexagonal.** `pat/` (entity, errors, ports, token generation) imports no
  infrastructure. `pat/postgres` is the adapter (sqlc, one query per file, like
  `auth/postgres`). `app/pat.go` holds the use cases. No HTTP/gin code.
- **Ports.** `pat.Repository` = `Writer` (`Insert`, `Revoke`, `RevokeAllForUser`) +
  `Reader` (`GetByHash`, `ListByUser`) + `LastUsedRecorder` (`TouchLastUsed`). Split because this repo lints
  `interfacebloat`; it mirrors `auth.CredentialStore`.
- **Reject rules live in the domain.** `PersonalAccessToken.Check(now)` returns
  `ErrRevoked` / `ErrExpired`. The store applies it in `GetByHash`, and
  `AuthenticatePAT` re-applies it so a repository that forgets can't
  authenticate a dead token.
- **Wiring.** `app.Config.PATs` (port) and `app.Config.PATPrefix`. `app.New`'s
  signature is unchanged. `PATs == nil` → use cases return `ErrPATsNotConfigured`.
- **Prefix is per app.** `GenerateToken(prefix)`; default `pat_`, finance-platform
  passes `fpat_`. Verification hashes the whole raw string, so the prefix never
  affects validation of existing tokens.

## Use cases (`app`)

| Method | Notes |
|---|---|
| `CreatePAT(ctx, userID, name, expiresAt *time.Time) (CreatedPAT, error)` | Trims name; `ErrInvalidName` if blank; `ErrInvalidExpiry` if not in the future. |
| `ListPATs(ctx, userID) ([]pat.PersonalAccessToken, error)` | Non-revoked only, newest first. Expired tokens are still listed. |
| `RevokePAT(ctx, id, userID) error` | Owner-scoped. Foreign, unknown, malformed or already-revoked id → `pat.ErrNotFound`. |
| `AuthenticatePAT(ctx, raw) (auth.Claims, error)` | Rejects not-found / revoked / expired / inactive owner, then best-effort `TouchLastUsed`. |

`AuthenticatePAT` reject errors: `pat.ErrNotFound`, `pat.ErrRevoked`,
`pat.ErrExpired`, `auth.ErrUserInactive` → respond 401. Anything else is an
infrastructure failure. `Claims` carries `UserID` **and** `Subject` (as the
issuer does); `TokenID` is empty, so a PAT has no JTI to log out.

### Account status

`ValidateAccessToken` never reads the user's status. It relies on
`SuspendAccount` calling `LogoutAll`, which revokes access/refresh tokens.
`LogoutAll` does not touch PATs, so mirroring that would let a suspended user's
PATs keep working. `AuthenticatePAT` therefore loads the owner on every call
and requires `StatusActive` (same bar as login: pending, suspended and deleted
are all rejected; soft-deleted users surface as `user.ErrNotFound`, mapped to
`auth.ErrUserInactive`). It costs one user lookup per PAT request.

## Schema — `migrations/015_create_personal_access_tokens.sql`

`personal_access_tokens(id uuid PK DEFAULT uuidv7(), user_id uuid NOT NULL FK
users ON DELETE RESTRICT, name, token_hash, token_prefix, expires_at,
revoked_at, last_used_at, created_at)`; unique index
`personal_access_tokens_token_hash_key (token_hash)`, index
`personal_access_tokens_user_id_idx (user_id)`.

Deviations from 001–014, on purpose:
- **`IF NOT EXISTS`** on the table and indexes (the older migrations use plain
  `CREATE`). identity's `migrate.Up` runs before the consumer's migrations, so
  on finance-platform's existing DB this must be a no-op for the table.
- No `expires_at > created_at` CHECK (010's pattern for session tokens):
  `CreatePAT` validates the expiry, and the CHECK would make an already-expired
  token impossible to fixture in store tests.

## Differences from finance-platform's implementation

| finance-platform | identity | Why |
|---|---|---|
| FK `ON DELETE CASCADE` | `ON DELETE RESTRICT` | Repo convention (008): users are soft-deleted. |
| Indexes `personal_access_tokens_token_hash_unique`, `idx_personal_access_tokens_user_id` | `personal_access_tokens_token_hash_key`, `personal_access_tokens_user_id_idx` | Repo naming (`_key`, `_idx`). |
| `pat.ErrNotFound` wraps `domain.ErrNotFound`; `ErrRevoked` = `"pat revoked"` | plain sentinels `"pat: not found"` etc. | Repo error style (`pkg: msg`); no dependency on an app's `domain` package. |
| `GenerateToken()`, hard-coded `fpat_` | `GenerateToken(prefix)` | Shared by several apps. |
| ID from DB `uuidv7()` default | ID from `uuid.NewV7()` in `app`, DB default kept | Repo convention (IDs generated in Go). |
| Single 5-method `Repository` with `nolint:interfacebloat` | `Writer` + `Reader` composed | Lint rule. |
| `postgres.New(pool)` | `postgres.NewStore(pool)` | Repo naming. |
| Account status not checked on the PAT path | Owner must be `active` | See above. |
| Blank name / past expiry left to the handler | Rejected in `CreatePAT` | Single enforcement point. |

Identical: columns and types, hash algorithm (SHA-256 hex of the full raw
string), `ListByUser` excludes revoked, owner-scoped `Revoke` (0 rows →
`ErrNotFound`), best-effort touch.

## finance-platform migration path

The DB schema is compatible and no token row is touched, so **already-issued
tokens keep working**: lookup is `SHA-256(raw)` against `token_hash`, unchanged.
(`TestHashToken` pins the SHA-256 vector.)

1. **Bump** `github.com/ralvarezdev/identity` to v1.5.0 (once tagged).
2. **Migrations.** identity's `migrate.Up` (already run before finance's own)
   applies 015: a no-op on the existing table, but it *adds* the two
   identity-named indexes. Then add a finance migration, e.g. `017_…`, that
   finishes the convergence. Leave 016 as is: on a fresh DB identity creates the
   table first, 016 becomes a no-op for the table and creates the legacy indexes,
   and this migration drops them, so fresh and existing DBs end up identical.

   ```sql
   -- +goose Up
   DROP INDEX IF EXISTS personal_access_tokens_token_hash_unique;
   DROP INDEX IF EXISTS idx_personal_access_tokens_user_id;
   ALTER TABLE personal_access_tokens
       DROP CONSTRAINT personal_access_tokens_user_id_fkey,
       ADD CONSTRAINT personal_access_tokens_user_id_fkey
           FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;
   -- +goose Down
   -- (irreversible convergence; nothing to restore)
   ```

   The FK swap is optional (hard-deleting users would then be blocked by PATs, as
   for every other identity table); skip it if you rely on cascade. Drop the
   legacy indexes only after 015 has run, or the token-hash lookup loses its index.
3. **Delete `backend/domain/pat/`** (entity, errors, port, token, `postgres/`,
   its sqlc config and generated code).
4. **Wire the store** where identity's `App` is built:
   ```go
   identityapp.Config{
       PATs:      patpg.NewStore(pool), // github.com/ralvarezdev/identity/pat/postgres
       PATPrefix: "fpat_",
       // …existing fields
   }
   ```
5. **`RequireAuth`** drops its `pats pat.Repository` parameter:
   ```go
   func RequireAuth(app *identityapp.App) gin.HandlerFunc { … }

   func authenticateBearer(c *gin.Context, app *identityapp.App, raw string) (identityauth.Claims, bool) {
       claims, err := app.AuthenticatePAT(c.Request.Context(), raw)
       return claims, err == nil
   }
   ```
   and the touch/`HashToken` logic disappears. Optionally log non-reject errors
   (anything not matching `pat.ErrNotFound/ErrRevoked/ErrExpired` or
   `auth.ErrUserInactive`) before returning 401.
6. **PAT handlers** call `app.CreatePAT` / `ListPATs` / `RevokePAT`. Map
   `pat.ErrNotFound` → 404 explicitly (it no longer wraps `domain.ErrNotFound`, so
   a generic `errors.Is(err, domain.ErrNotFound)` mapper won't catch it) and
   `ErrInvalidName` / `ErrInvalidExpiry` → 400. `CreatedPAT.Raw` is the only
   copy of the token.
7. **Behavior change to expect:** a suspended, pending or deleted owner's PAT
   now returns 401 (before, it authenticated).
8. **Tests:** finance's `testutil`/`pgconv` usage for PATs goes away with the
   package; add one integration test that a pre-existing `fpat_…` row still
   authenticates through `AuthenticatePAT`.

ralvagym: same wiring with its own `PATPrefix`; it gets the table from
`migrate.Up` with nothing to converge.

## Revocation and last-used tracking

- **Everywhere sessions end, PATs end.** `App.revokeAllCredentials` revokes a
  user's sessions (`auth.LogoutAll`) and then, when `Config.PATs` is set, every
  PAT (`pat.Writer.RevokeAllForUser`). All six paths that used to call
  `LogoutAll` go through it: `LogoutAll`, `ChangePassword`, `ResetPassword`,
  email-change confirmation, `SuspendAccount` and `DeleteAccount`. The trade-off
  is deliberate: a routine password change also revokes the user's API keys, so
  automation using a PAT must be re-keyed. If either step fails the error is
  returned, so a stolen token can't survive silently; sessions are revoked first.
- **`last_used_at` is throttled.** `AuthenticatePAT` already holds the record it
  just loaded, so it skips the write when `LastUsedAt` is newer than
  `Config.PATTouchInterval` (default 1 minute; negative = every request). No SQL
  or port change was needed, and `last_used_at` is accurate to within the
  interval.

## Known limits

- No Valkey/cache layer, by design: every PAT request hits Postgres twice
  (token + owner), plus at most one write per interval.
- `pat.Writer` gained `RevokeAllForUser`, so a custom `pat.Repository`
  implementation (a test fake, say) must add it.
