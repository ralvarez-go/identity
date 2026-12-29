---
title: Support in-place identity confirmation for account security changes
priority: p2
section: identity
related:
    - ralvapass#5jb5by
---
## Why
`ralvapass#5jb5by`: with user proof required, account security changes need a sign-in from the last 15 minutes, but a signed-in user has no way to re-prove identity in place (password or second factor) and get a new `auth_time` for the same session. `WithStepUp` only covers the sign-in challenge.

## Work
Design and add the library operation (for example `ConfirmIdentity` on `auth.Service`) that accepts the current session and a password or second-factor proof, verifies it, and issues/updates the session's access token with a fresh `auth_time` without starting a new session. It needs a contract RPC and service/client exposure, tracked separately; keep the library API additive.

## Done when
The library has the operation with tests (fresh proof accepted, wrong proof refused, `auth_time` updated on the same session), and the service/client/contracts items link back here.
