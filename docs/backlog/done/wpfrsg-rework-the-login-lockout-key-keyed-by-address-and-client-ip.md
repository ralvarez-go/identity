---
title: 'Rework the login lockout key: keyed by address **and client IP** (`login:<email>|<ip>` from `DeviceInfo.IP`),'
priority: p3
section: identity
topics:
    - identity
---

so a third party who knows an address can no longer lock its owner out from another one; `LoginThrottle`'s three methods take the IP, and an empty IP keeps the account-wide key

review: [identitygin audit](../../reviews/2026-10-27-identitygin-audit.md)
change: [login lockout key](../../changes/2026-10-28-login-lockout-key.md)
