---
title: 'Decide where the widening approvals of S10 live'
priority: p1
section: identity
topics:
    - identity
---

in the library, in two pool-scoped tables added by migration 040 (`pool_setting_approvals` with the `required_approvals` snapshot, and `pool_setting_approval_votes` with one vote per administrator), with `tenancy.WithRequiredApprovals(n)` as the platform switch (1 by default, 2 for two-person)

adr: [ADR 0008](../../adr/0008-bind-credentials-to-the-application.md)
