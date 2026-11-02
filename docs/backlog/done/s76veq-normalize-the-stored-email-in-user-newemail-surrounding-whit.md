---
title: 'Normalize the stored email in `user.NewEmail`'
priority: p3
section: identity
topics:
    - identity
---

surrounding whitespace trimmed, Unicode NFC, lower-cased, so the row, the JWT claim, the mails and the API carry one string; `citext` keeps the existing rows comparable and provider-specific rewriting (Gmail dots, `+tags`) is deliberately out

change: [email normalization](../../changes/2026-10-28-email-normalization.md)
