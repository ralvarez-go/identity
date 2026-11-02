---
title: 'Rotation for `BackupCodePepper`'
priority: p3
section: identity
topics:
    - identity
---

`auth.Config.BackupCodePeppers` and `BackupCodePepperVersion` add a versioned keyring (`h3:v<N>:`), keeping `h2:` and the legacy SHA-256 readable, so a key can be rotated and retired without invalidating the codes still in use

plan: [adoption plan, C8](../../plans/2026-10-26-better-auth-adoption.md)
change: [key versions](../../changes/2026-10-27-key-versions.md)
change: [backup-code pepper rotation](../../changes/2026-10-28-backup-code-pepper-rotation.md)
