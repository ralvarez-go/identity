---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-28-discoverable-passkey-login.md, changes/2026-10-27-hooks.md, backlog/identity.md]
---

# Passkey sign-ins fire the login hooks

## Why

`identity.WithAfterLogin` fires from `Login` and `CompleteTwoFA`, but neither passkey sign-in
fired it: `FinishWebAuthnLoginFor` (email first) and `FinishDiscoverableWebAuthnLogin` issued the
token pair and returned. A consumer that audits sessions, provisions a profile or records the last
login from `LoginEvent` silently missed every passkey session — the strongest factor was the one
it could not see.

## What changed

- `FinishWebAuthnLogin`, `FinishWebAuthnLoginFor` and `FinishDiscoverableWebAuthnLogin` call the
  same `fireAfterLogin` as `Login` once the pair is issued. The event carries the user's id and
  email from the result, the request's `DeviceInfo`, and `TwoFA: false`: a passkey with user
  verification is a complete proof, so no second factor is involved. A failed assertion, a
  ceremony of another user or an inactive account still fires nothing.
- `LoginEvent`'s documentation now lists the three passkey entry points beside `Login` and
  `CompleteTwoFA`, so a consumer reading only the hook doc knows where it fires.
- `TestPasskeyLogin_FiresTheAfterLoginHook` signs in with `identitytest.Passkey` through both
  passkey flows against the real WebAuthn verification and asserts two events with the user, the
  device and `TwoFA` unset.

## Impact and migration

None for callers: the hooks are optional and a passkey login behaves the same. A consumer whose
hook sends mail, writes an audit row or provisions state now sees passkey sessions too, which is
the intended behaviour and may be the first time its hook runs for those users.

## Not included

- A `Before` hook for the passkey sign-ins: the email is unknown at the start of the usernameless
  flow, and `LoginInput` has nothing useful to carry.
- A field on `LoginEvent` naming the method (password, passkey, federated). Recording the last
  login method is a separate backlog item (Phase E).
