---
title: 'The platform credential is checked too (done 2026-10-30)'
priority: p2
section: identity
topics:
    - identity
---

`validate --multi-pool --platform-dsn` gains `platform-role` (it must bypass), `platform-separation` (not the application role, not a role it inherits) and `platform-privilege` (reads the administration tables and prunes the trail). Without the flag the three lines are skipped. See [the privilege model](../../guides/privilege-model.md)

change: [platform pair checks](../../changes/2026-10-30-platform-pair-checks.md)
