---
title: 'Retire the legacy data readers once `LegacyDataReport` reaches zero in every pool'
priority: p3
section: identity
topics:
    - identity
---

plain-text TOTP secrets, `h2:`/bare SHA-256 backup codes and bcrypt verification. Decided 2026-10-28: the readers stay until the data is migrated; the report is the gate (unversioned ceremony signatures live minutes and need no count)

change: [legacy data report](../../changes/2026-10-28-legacy-data-report.md)
