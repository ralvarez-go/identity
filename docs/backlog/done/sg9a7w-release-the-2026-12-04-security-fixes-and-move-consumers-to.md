---
title: Release the 2026-12-04 security fixes and move consumers to them
priority: p1
section: identity
topics:
    - security
    - redeploy
---
## Problem

The security fixes of 2026-12-04 are unreleased. Release the root module, then `gin` (its `go.mod` still
requires `v3.6.0`: with it `PasskeyRoutes.Register` fails, and gin tests pass only under a `go.work`).

## Consumers and deployments must

- Raise `gin/go.mod` to the new root release and tag `gin`.
- Upgrade every process that reads TOTP secrets before any of them writes `enc:v<N>:gcm-aad:`; do not roll
  back past this release afterwards.
- Handle `NeedsTwoFA` from `FinishWebAuthnLogin(For)`.
- Call `GenerateTOTPFresh` and `EnableTOTPFresh` from their own TOTP routes.
- Fill `DeviceInfo.IP` on the OAuth callback.
- Give `NewServiceTokens` a pool reader if `Applications` is not `org.Service`.
- Custom `Authenticator`, `Accounts` or `user.FieldUpdater` implementations: add the new methods
  (`VerifyPasswordThrottled`, `IssueBoundOTT`, `ConfirmEmailChangeTo`, `CancelEmailChange`, `ConfirmPendingEmailIf`).
- Open `SealedTokens` with `TOTPSealer.OpenFor` and `auth.PurposeOAuthTokens`.
- Check an internal importer in a consumer app: it seals unbound and compares with `Open`.

Users: email-change links and signed stateless ceremonies issued before the upgrade are refused.

The same release carries algorithm selection (`jwt.Algorithm`, `crypto status|reseal|preflight`,
`keys rotate`; see CHANGELOG Unreleased). It builds with Go 1.27.3 or later and switches nothing by itself;
the consumer work for a switch is `a1nyk5` and `rhh8ys`. Unkeyed `jwt.JWK` literals no longer compile.

## Done when

Root and `gin` are tagged and each consumer builds and passes against them.

Progress 2026-12-07: nothing can be tagged yet because `task check` is red on main for reasons that predate this work (`ct109z`: 25 lint findings, three check scripts at mode 644, no pinned `govulncheck`). Proposed version: `v3.7.0` (minor; the API stays additive), then `gin/v0.12.0`. Order after the tag: the app `client/` and server, then the consumers (`a1nyk5` is only the algorithm switch). The per-repo deploy actions are drafted in `~/Dev/security-night/RELEASE.md`.
