---
title: 'Remove the APIs deprecated for v3: `NewFromDeps`, `RequestEmailChange`, `DeleteAccount` and `DisableTOTP` (use the `Fresh` variants), `jwt.New` (`NewChecked`), `KeyedConfig.LegacySecret` and HS256 verification, and the `FinishWebAuthn*` wrappers (use the `For` variants); tenancy''s deprecated methods stay because consumers still call them and there is no replacement'
priority: p3
section: identity
topics:
    - identity
---
change: [remove deprecated APIs](../../changes/2026-10-28-remove-deprecated-apis.md)
