---
title: 'Measure the legacy data instead of guessing when its readers can go'
priority: p3
section: identity
topics:
    - identity
---

`Service.LegacyDataReport` counts the password hashes by algorithm, the enabled TOTP secrets outside `enc:v<N>:` and the backup codes outside the `h3:v<N>:` keyring form, through `user.PlaintextTOTPSecretCounter` and `auth.LegacyBackupCodeCounter` (Postgres and memory, both storetest suites); the decision is to keep the readers until the count is zero

change: [legacy data report](../../changes/2026-10-28-legacy-data-report.md)
