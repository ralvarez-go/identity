---
status: active
project: identity
date: 2026-10-28
related: [plans/2026-10-27-publish-the-ecosystem.md, changes/2026-10-27-options-constructor.md, changes/2026-10-28-remove-deprecated-apis.md, changes/2026-10-28-trusted-devices.md]
---

# Upgrading the consumers to identity v3

## Nothing since v2.15.0 is published

The last tags are **identity v2.15.0** and **identitygin v0.6.0**. Everything in
`done/2026-10.md` after them is unreleased, unpushed and untagged, including the
path change to `go.ralvarez.dev/identity/v3`. This guide lists what a consumer
can adopt and what it must change when it moves.

## Required changes (breaking)

| Change | What to do |
|---|---|
| `identity.New` takes `Deps` and options | replace the positional constructor; `NewFromDeps` is **removed** |
| `migrate.Status` returns segments; `Up` takes slices | read `[]migrate.SegmentStatus`; pass optional slices to `Up` |
| Migrations **028** (`suspended_*`), **029** (`trusted_devices`), **030** (`must_change_password`, `password_rechecked_at`) **031** (`audit_events.pool_id`), **032** and **033** (`users.email` becomes `text`, kept lower case by a trigger), **034** (`UNIQUE (id, pool_id)` on `users` and `applications`) and **035**–**037** (`pool_id` on `personal_access_tokens`, `service_accounts` and `app_memberships`) and **038**, **039** (`pool_id` on the six user-owned token tables and on `roles`, `permissions`, `role_permissions` and `user_roles`) | run `migrate up` (or `cmd/identity migrate up`); a direct `INSERT` into those ten tables must set `pool_id`, and a role can only be granted inside its own pool and paired with its own application's permissions. 038 adds a foreign key to `users` where four tables had none, so it stops if an orphan token row exists: clean it up first |
| Login lockout is keyed by address **and IP** | `CheckAttempts`/`RecordFailure`/`ResetAttempts` take the IP; `DeviceInfo.IP` must come from a trusted source |
| Email change requires a fresh session and mails twice | call `RequestEmailChangeFresh`; the old address gets the first notice |
| Password-taking `DeleteAccount` and `DisableTOTP` are **removed** | use `DeleteAccountFresh`/`DisableTOTPFresh` with the validated claims; map `auth.ErrStaleSession` |
| `jwt.New` **removed** | use `jwt.NewChecked` |
| `KeyedConfig.LegacySecret`/HS256 **removed** | move to EdDSA; HS256 tokens no longer verify |
| `FinishWebAuthnRegistration`/`Login` **removed** | use the `…For` variants (they check the ceremony's user) |
| `identity.RoleMemberCounter` **removed** | a custom store implements `user.RoleMemberCounter` |
| `identitygin` cookies are `Secure` by default | pass `Insecure: !cookieSecure` in development; keep `TrustProxies` + `CheckTrustedProxies` |
| `identitygin` string context keys **removed** | handlers use `Claims`/`AuthMethod`; tests seed with `SetClaimsForTest` |
| A new password may not contain the account's email or name | expect `auth.ErrPasswordDenied` (422); neutralise fixtures that did |
| Emails are stored trimmed, NFC and lower-cased, and `users.email` is `text` | the migration lower-cases old rows and a trigger lower-cases every write; plain SQL that matched case-insensitively must pass lower case (`identitymirror`, the identity-service `importer` and finance `devseed` read or write addresses themselves) |
| `identitytest.WithoutAccounts` uses `DisableAccounts` | only affects consumer tests |
| `WithAfterLogin` now fires for passkey sign-ins | no action, but a hook that assumed otherwise changes |
| User reads and writes **by id are scoped to the pool** on the context | an id from another pool is `user.ErrNotFound`; a caller that acts on a user across pools must put that user's pool on the context with `scope.WithPool` first. Every flow resolves the user through that lookup, so in a multi-pool deployment the pool must be on the context **before** the call — including login, refresh, magic link, passkey and PAT (see [secret lookups and the pool](../designs/2026-10-29-secret-lookups-and-the-pool.md)) |
| Every tenant row carries `pool_id` (migrations 035–039) and a composite foreign key pins it to its parent | a row can no longer name another pool's user, application, role or permission; the schema refuses it with or without the policies |
| **Service-account client ids must carry the pool prefix** (`<poolUUID>.<hex>`) | a legacy `sa_...` id cannot be routed: the token endpoint scopes the pool from the prefix and the store filters by it, so the account authenticates nowhere and `/oauth/token` answers 401 (`invalid_client`). Run `identity service-accounts prefix --pool <pool-uuid>` (dry run first; `--legacy-ttl` keeps the old id valid while its owners switch) and hand each consumer its new client id. This bit the homelab deploy of identity-service v0.5.0-rc.2 on 2026-11-03 |
| `pat`, `serviceaccount` and `org` **filter by the pool on the context** | a token, account or membership of another pool is "not found" and a write against it does nothing; pass `scope.WithPool`, or `WithRequiredPool()` on the store to fail with `scope.ErrNoPool` instead of acting in the default one. `org` keeps pools, `CreateApplication`, `RepointApplication` and `GetApplicationByCode` unscoped (platform work); a membership that names a user of another pool is `org.ErrUserNotFound` |
| `ListAudit` returns only the context's pool | an operator reading every pool's audit must call it per pool with `scope.WithPool` (a platform-wide reader is not offered yet) |

## New features a consumer can adopt (opt-in)

- **Accounts, OAuth and email sign-in, passkey sign-up/sign-in** (sessions,
  linking, last-method guard, magic link and email code), with the `identitygin`
  routes: `OAuthRoutes`, `EmailSignInRoutes`, `AccountRoutes`, `PasskeyRoutes`,
  `PasskeyLoginRoutes`, `ImpersonationRoutes`, `EmailChangeRoutes`.
- **Step-up challenge** (`WithStepUp`, `LoginWithChallenge`, 428): caps guessing
  per address across IPs.
- **Suspension**: `SuspendAccountFor`, `ReactivateExpired` (schedule it),
  `ListUsersFiltered`, `WithAfterSuspend`.
- **Impersonation**: `Impersonate`/`EndImpersonation`, `WithImpersonationTTL`,
  `WithImpersonationPolicy`, `identitygin.RejectImpersonation`.
- **Password policy**: `WithPasswordPolicy` with `hibp` and `denylist`; the new
  identity check; Argon2id as the recommended hasher (`argon2id.New`), with
  bcrypt still verifying and rehashing. `WithPasswordRecheck` (needs a policy,
  migration 030) re-checks a stored password in the background and marks it:
  the sign-in response's `user.must_change_password` (in the `identitygin` body)
  or `auth.UserInfo.MustChangePassword` is the signal to send the user through
  the password change; call `WaitPasswordRechecks` at shutdown.
- **Settings**: `BackupCodeCount`, `MaxUserPageSize`, `MaxUserSearchResults`,
  `authvalkey.NewPermCacheWithVersionTTL`.
- **Key rotation**: `BackupCodePeppers`/`BackupCodePepperVersion`.
- **Operations**: `PasswordHashReport` (migration off bcrypt), `cmd/identity`
  (`migrate`, `keys generate`, `validate`), `Observer` (sign-ins, refreshes, impersonation)
  and the optional `PasswordHashObserver` (hash algorithm and duration), with
  the `identityotel` adapter.
- **Trusted devices**: `TrustDevice`/`TrustedDeviceLogin`,
  `ListTrustedDevices`/`RevokeTrustedDevice(s)`, the `identitygin`
  `TrustedDeviceRoutes` (`GET /trusted-devices`, `DELETE
  /trusted-devices/:id`) and the `__Host-trusted_device` cookie helpers.
- **Row-level security by pool** (opt-in, optional SQL): `rls.Enable()`/`Disable()`
  in `migrations/rls`, `WithRowLevelSecurity()` on the five Postgres stores, and
  `roles.AuditAppendOnly` for the audit trail. It needs **two** database roles: the
  application one (subject to the policies, no `BYPASSRLS`, not the table owner)
  and a platform one that bypasses them for pool administration, retention and
  cross-pool reports. A connection of the application role without the pool on the
  context reads and writes nothing — a prune that returns 0 forever is a
  misconfigured role. Read [the operating guide](row-level-security.md) before
  turning it on.

## Per consumer

- **finance-platform** and **finance-platform-bus**: `DisableTOTP` →
  `DisableTOTPFresh`; tests that seed `ContextClaimsKey` → `SetClaimsForTest`.
- **ralvagym** and **ralvagym-bus**: the same `DisableTOTP` change.
- **repuestos-edge-insiders**: the same `DisableTOTP` change.
- **identity-service**: `NewFromDeps` → `New`; `RequestEmailChange`,
  `DeleteAccount`, `DisableTOTP` → `…Fresh`; its org calls stay. It is also
  the place to fill `actor` for `identityclient` (the owner's work).
- **notifier-service**: none of the removed symbols; only the path/import
  migration.
- **uns-platform**: `jwt.New` → `NewChecked`.
- **identity client**: the owner's implementation; not touched.

## Order

1. Migrate the module path (script from outside the repo) and run migrations 028,
   029 and 030.
2. Apply the required changes per repo, starting with `New` and the `…Fresh`
   methods; compile with `GOWORK=off`.
3. Add `TrustProxies`/`CheckTrustedProxies` and a trustworthy `DeviceInfo.IP`
   before relying on the lockout.
4. Adopt the opt-in features one by one; each has its change record under
   `docs/changes/`.

The consumer queues already carry these items: finance (`finance.md`), ralvagym
(`ralvagym.md`), identity-service (`platform.md`, which covers notifier and the
`-bus` modules) and repuestos (uncommitted there).
