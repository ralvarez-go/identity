---
title: 'Move the canonical email form to the `email` kit: `email` v0.5.0 adds `CanonicalAddress` (trim, NFC, ASCII domain via IDNA, lower-cased; refuses a display name, comment or quoted local part with `ErrNotBareAddress`) and `Address.Addr()`; `user.NewEmail` keeps identity''s stricter format check but stores the kit''s form, so `normalizeEmail` is gone. An internationalized domain is now accepted as punycode'
priority: p3
section: identity
topics:
    - identity
---
change: [email kit canonical](../../changes/2026-10-28-email-kit-canonical.md)
