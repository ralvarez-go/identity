---
title: 'Canonicalize the email at every entry point: `canonicalEmail` (the stored form when valid, trimmed and lower-cased otherwise) runs once in `Login`/`LoginWithChallenge`, `RequestPasswordReset`, `ResendVerification`, `RequestMagicLink`/`RequestEmailCode`, `FinishEmailCode`, `BeginWebAuthnLogin` and the admin `FindUserByEmail`, and `requestEmailChange` keeps the parsed `em.String()` for `pending_email` and both mails'
priority: p3
section: identity
topics:
    - identity
---
change: [email boundaries](../../changes/2026-10-28-email-boundaries.md)
