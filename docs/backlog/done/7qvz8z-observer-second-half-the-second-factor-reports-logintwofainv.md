---
title: 'Observer, second half: the second factor reports `LoginTwoFAInvalid`/`LoginTwoFAExpired` instead of sharing'
priority: p3
section: identity
topics:
    - identity
---

`invalid_credentials` with a wrong password, and the optional `identity.PasswordHashObserver` receives the algorithm (read from the stored hash), the operation, the outcome and the duration of every password the hasher touches, through a decorator around `Deps.Hasher`; `identityotel` maps it to `identity.password_hash.duration`. The audit metrics (publish failures, fallback inserts, sink lag) stay in identity service's `internal/observe`: audit is not wired through this best-effort port

change: [observer second half](../../changes/2026-10-28-observer-second-half.md)
