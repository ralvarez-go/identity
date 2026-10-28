---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-options-constructor.md, changes/2026-10-27-session-freshness.md, changes/2026-10-27-email-change-hardening.md, plans/2026-10-27-publish-the-ecosystem.md]
---

# The deprecated APIs are gone for v3

## Why

Each of these was deprecated during v2.x with a replacement that is either safer or simpler, and the
release is v3: consumers migrate once, in the same pass as the module path change, so keeping the
old forms only keeps two ways to do the same thing and a false sense that they are maintained. The
[options constructor](2026-10-27-options-constructor.md), the
[session freshness](2026-10-27-session-freshness.md) work and the
[email-change hardening](2026-10-27-email-change-hardening.md) are the origin of most of them.

## What was removed

| Removed | Use instead | Why |
|---|---|---|
| `identity.NewFromDeps` | `identity.New` | same value, also accepts options |
| `Service.RequestEmailChange` | `RequestEmailChangeFresh` | fresh session plus a notice to the old address |
| `Service.DeleteAccount` | `DeleteAccountFresh` | fresh session instead of re-asking the password |
| `Service.DisableTOTP` | `DisableTOTPFresh` | fresh session instead of re-asking the password |
| `authjwt.New` | `authjwt.NewChecked` | validates the signing secret |
| `KeyedConfig.LegacySecret` and HS256 verification | EdDSA only | the asymmetric cutover is over; HS256 is rejected by the issuer and the verifier |
| `FinishWebAuthnRegistration` / `FinishWebAuthnLogin` (auth and root) | the `For` variants | the old ones trusted the ceremony alone, so a leaked id could complete a registration into another account |
| `TOTPBackupCodeLength` | `DefaultBackupCodeLength` | the old constant had no caller; 8-character codes still validate |

The `finishWebAuthnRegistration` helper lost its `bind` flag (only the removed wrapper passed
false), and the tests moved to the `Fresh`/`For` paths.

## What stayed, and why

- **Tenancy's deprecated methods** (`DeletePool`, `RepointApplication`, `DeleteApplication`,
  `SuspendMembership`): no consumer calls them (verified across the workspace on 2026-10-28), so
  their notes are accurate, but they have **no replacement** — there is no pool or application
  deletion workflow and no membership-suspension alternative — so removing them would remove
  functionality, not a duplicate. They stay until that decision is made. The tenancy methods
  consumers do call (`CreateApplication`, `GrantMembership`, `GetPool`) are not deprecated.
- **Adapter constructors** (`auth/postgres.NewThrottle`, `user/postgres.NewStore`, …): consumers
  call them; `deadcode` only sees this module.
- **Legacy data readers**: the unversioned TOTP secret, `enc:v1`, `h2:` backup codes, bare SHA-256
  codes, unversioned ceremony signatures and bcrypt hashes. Removing them would invalidate stored
  data; a retirement needs its own decision and, for the hashes, a migration.

## Consumer migration

The v3 path change already touches every consumer's imports, so these go in the same pass. `grep`
over the workspace found:

- **finance-platform** and **finance-platform-bus**: `DisableTOTP` → `DisableTOTPFresh`.
- **ralvagym** and **ralvagym-bus**: `DisableTOTP` → `DisableTOTPFresh`.
- **repuestos-edge-insiders**: `DisableTOTP` → `DisableTOTPFresh`.
- **identity-service**: `NewFromDeps` → `New`, `RequestEmailChange` → `RequestEmailChangeFresh`,
  `DeleteAccount` → `DeleteAccountFresh`, `DisableTOTP` → `DisableTOTPFresh`.
- **uns-platform**: `jwt.New` → `jwt.NewChecked`.
- **notifier-service** and the other modules: no use of the removed symbols was found; a build
  after the path migration confirms it.

Each consumer's backlog carries the item (finance, ralvagym, repuestos and the platform queue, which
covers identity-service, notifier-service and the cross-repo work). The method payloads are the
same; only the authorization changes, and the caller must have a fresh session and handle
`auth.ErrStaleSession`.

## Verification

`task check`, the full `go test -race ./...` and the archtest pass. The only archtest exception
(`user/postgres/db -> auth`) disappeared with the sqlc override cleanup, so the baseline is empty.
