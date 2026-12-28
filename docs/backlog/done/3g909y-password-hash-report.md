---
title: 'Password-hash report: `identity.Service.PasswordHashReport` counts the pool''s stored hashes by algorithm'
priority: p3
section: identity
topics:
    - identity
---

(Argon2id, bcrypt, other) through the optional `user.PasswordHashCounter`; Postgres and memory implement it and `user/storetest` covers them

change: [password hash report](../../changes/2026-10-28-password-hash-report.md)
