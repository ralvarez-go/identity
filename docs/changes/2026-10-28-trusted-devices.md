---
status: draft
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

## What is missing

- The **list/revoke routes** in `identitygin` and the service listing that needs
  a new port method.
- The **storetest** case that holds Postgres and memory to the same behavior.
- The **end-to-end TOTP test**: the current tests cover issuance, an invalid
  pre-auth token and revocation, not a user with TOTP signing in through a
  remembered device.
- The `trusted_device` cookie is a **test seam** today: the app's 2FA finish must
  call `TrustDevice` and `SetTrustedDevice`, and its login must try
  `TrustedDeviceLogin` before `CompleteTwoFA`.

## Decisions

30-day TTL by default, host-only cookie, and a valid device skips TOTP entirely
until it expires or is revoked. The cookie is `SameSite=Lax` (not Strict) so it
survives a top-level navigation back to the login page.
