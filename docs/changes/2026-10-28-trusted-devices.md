---
status: done
project: identity
date: 2026-10-28
related: [backlog/identity.md]
---

# A remembered device skips the second factor

## What exists

- Migration 029 `trusted_devices`: a hashed token, its user, expiry, user agent,
  IP and last use.
- `auth.TrustedDeviceStore` (`Save`, `FindByTokenHash`, `Revoke`) plus the
  optional `TrustedDeviceRevoker` and `TrustedDeviceToucher`.
- Postgres and in-memory adapters; `auth.Service.TrustDevice` issues the raw
  token, `TrustedDeviceLogin` consumes the pending 2FA when the token belongs to
  its user and is current (and records the use), and `RevokeTrustedDevice(s)`
  removes one or all.
- `identity` wrappers (`TrustDevice`, `TrustedDeviceLogin`, `RevokeTrustedDevice`,
  `RevokeTrustedDevices`), the after-login hook on the trusted login, and
  best-effort revocation on password change, TOTP disable, sign-out everywhere
  and account erasure.
- `identitygin`: `SetTrustedDevice`/`ClearTrustedDevice`/`TrustedDeviceToken`,
  a `__Host-trusted_device` cookie (host-only, HttpOnly, Secure, SameSite=Lax)
  with a fallback name for an insecure or domain-scoped configuration.

## The rest of the feature

- `TrustedDeviceLister` (`ListTrustedDevices`) in auth and the root; the memory
  and Postgres adapters list only current devices.
- `identitygin.TrustedDeviceRoutes`: `GET /trusted-devices` (never the token
  hash) and `DELETE /trusted-devices/:id`, behind `RequireAuth` and
  `RequireSession`.
- `auth/storetest.RunTrustedDevices` holds both stores to the same behavior:
  save/find, an expired device, the list, `last_used_at`, revoking another
  user's device, revoke and revoke-all.
- An end-to-end test with a TOTP-enabled user signs in through
  `TrustedDeviceLogin` without a code.

## Decisions

30-day TTL by default, host-only cookie, and a valid device skips TOTP entirely
until it expires or is revoked. The cookie is `SameSite=Lax` (not Strict) so it
survives a top-level navigation back to the login page.
