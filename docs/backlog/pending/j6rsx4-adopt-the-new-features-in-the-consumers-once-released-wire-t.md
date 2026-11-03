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
`internal/identityerr` for the classifiers. Still to adopt: `RejectImpersonation` on the password/TOTP/passkey routes, step-up
and argon2id.

Also 2026-11-03, in the same two: `TrustProxies` + `CheckTrustedProxies` replace each app's own `SetTrustedProxies` copy, so a
list that lets a client pick its own address fails startup instead of poisoning the login lockout key. `must_change_password`
now reaches the clients: the proto had no field for it, so it died at the gRPC boundary — contracts v0.32.0 adds
`User.must_change_password` (field 9, additive), identity-service fills it in `resultProto` and `userProto`, identityclient
v0.14.0 maps it onto `auth.UserInfo` and `user.User`, and both apps serve it on `AuthUser`/`AccountUser` (sign-in, 2FA,
passkey, `/auth/me`). `RejectImpersonation` stays pending for a different reason: neither app issues an impersonation token,
so the guard would protect nothing today.

finance-platform also renamed `auth.pat_max_ttl` to `auth.pat_default_ttl` (`FINANCE_AUTH_PAT_DEFAULT_TTL`): it never capped
anything — `internal/patpolicy` only used it as the expiry a request that names none gets, while the maximum is identity's
`pat.Config.PATMaxTTL` and its 422 is the single rule. Two findings from that pass: the committed finance tree did not build
(two gRPC files still imported the removed `internal/identityport`; fixed), and its generated OpenAPI artifacts were stale for
the PAT `permissions` field of the previous session (`internal/apiclient/types.gen.go`, `bruno/collection.json`,
`web/src/types/api.ts`, and `web/src/api/schema.d.ts` in ralvagym). Unrelated bug found there: ralvagym's `task web:types`
points at `../openapi/openapi.yaml`, which does not exist; the spec is `contracts/openapi/openapi.yaml`.

change: [Argon2id hasher](../../changes/2026-10-27-argon2id-hasher.md)
change: [impersonation](../../changes/2026-10-27-impersonation.md)
change: [vulnerability scan and leak check](../../changes/2026-10-27-vuln-and-leak-gate.md)
