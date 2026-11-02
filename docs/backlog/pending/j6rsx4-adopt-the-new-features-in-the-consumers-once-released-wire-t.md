---
title: 'Adopt the new features in the consumers once released (wire'
priority: p2
section: identity
topics:
    - identity
---

`tenancy.WithAuditor(identity.NewPoolAuditor(...))` and a `NewCredentialRevoker` that includes the auth and PAT stores, so a pool suspension is audited and cuts credentials; finance-platform, ralvagym, repuestos-edge-insiders, identity-service, notifier-service, the two `-bus` modules): `TrustProxies` and `CheckTrustedProxies` at startup, a trustworthy client IP in `DeviceInfo` (it is half of the login lockout key), `Insecure` in place of `Secure`, `RejectImpersonation` on the password, TOTP and passkey routes, `RequestEmailChangeFresh` in place of the removed `RequestEmailChange`, `DeleteAccountFresh`/`DisableTOTPFresh` in place of the removed password-taking forms, `identity.New` in place of `NewFromDeps`, `jwt.NewChecked` in place of `jwt.New`, the `FinishWebAuthn*For` methods in place of the removed ones, `RefreshReuseGrace` (a few seconds) with the client retrying on `ErrTokenRotated`, `WithPasswordPolicy` with `hibp` and `denylist`, `SuspendAccountFor`, and a move from bcrypt to `argon2id` (size `MaxConcurrent` x `MemoryKiB` for each process; do not go back to bcrypt once users hold passwords over 72 bytes). The opt-in additions: `WithStepUp` plus the login body's proof and `LoginWithChallenge`, `ReactivateExpired` on a schedule, `ListUsersFiltered` in the admin screen, `WithAfterSuspend`, `WithImpersonationTTL` and `WithImpersonationPolicy`, `PasswordHashReport` while the hashes migrate, `WithPasswordRecheck` (migration 030) plus the `must_change_password` promise in the sign-in response, and the `BackupCodePeppers` keyring when rotating the pepper

change: [Argon2id hasher](../../changes/2026-10-27-argon2id-hasher.md)
change: [impersonation](../../changes/2026-10-27-impersonation.md)
change: [vulnerability scan and leak check](../../changes/2026-10-27-vuln-and-leak-gate.md)
