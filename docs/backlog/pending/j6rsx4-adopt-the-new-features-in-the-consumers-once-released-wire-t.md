---
title: 'Adopt the new features in the consumers once released (wire'
priority: p2
section: identity
topics:
    - identity
---

`tenancy.WithAuditor(identity.NewPoolAuditor(...))` and a `NewCredentialRevoker` that includes the auth and PAT stores, so a pool suspension is audited and cuts credentials; finance-platform, ralvagym, repuestos-edge-insiders, identity-service, notifier-service, the two `-bus` modules): `TrustProxies` and `CheckTrustedProxies` at startup, a trustworthy client IP in `DeviceInfo` (it is half of the login lockout key), `Insecure` in place of `Secure`, `RejectImpersonation` on the password, TOTP and passkey routes, `RequestEmailChangeFresh` in place of the removed `RequestEmailChange`, `DeleteAccountFresh`/`DisableTOTPFresh` in place of the removed password-taking forms, `identity.New` in place of `NewFromDeps`, `jwt.NewChecked` in place of `jwt.New`, the `FinishWebAuthn*For` methods in place of the removed ones, `RefreshReuseGrace` (a few seconds) with the client retrying on `ErrTokenRotated`, `WithPasswordPolicy` with `hibp` and `denylist`, `SuspendAccountFor`, and a move from bcrypt to `argon2id` (size `MaxConcurrent` x `MemoryKiB` for each process; do not go back to bcrypt once users hold passwords over 72 bytes). The opt-in additions: `WithStepUp` plus the login body's proof and `LoginWithChallenge`, `ReactivateExpired` on a schedule, `ListUsersFiltered` in the admin screen, `WithAfterSuspend`, `WithImpersonationTTL` and `WithImpersonationPolicy`, `PasswordHashReport` while the hashes migrate, `WithPasswordRecheck` (migration 030) plus the `must_change_password` promise in the sign-in response, and the `BackupCodePeppers` keyring when rotating the pepper

Done 2026-11-03, in `ralvagym` and `finance-platform`: identity v3.1.0, `identitygin` v0.8.0 and `identityclient` v0.13.1; cookies
opt out of `Secure` with `Insecure: !cookie_secure` (v3 made `Secure` the default, so dev over HTTP had stopped working); the PAT
create endpoints take and return permission scopes; the identity port is `internal/identitysvc` split by capability, with
`internal/identityerr` for the classifiers. Still to adopt: `TrustProxies` + `CheckTrustedProxies` at startup (only where the
deployment does not use the platform header), `must_change_password` from the sign-in response, `RejectImpersonation` on the
password/TOTP/passkey routes, step-up and argon2id.

change: [Argon2id hasher](../../changes/2026-10-27-argon2id-hasher.md)
change: [impersonation](../../changes/2026-10-27-impersonation.md)
change: [vulnerability scan and leak check](../../changes/2026-10-27-vuln-and-leak-gate.md)
