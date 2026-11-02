---
title: 'Keep and un-deprecate tenancy''s `DeletePool`, `RepointApplication`, `DeleteApplication` and `SuspendMembership`'
priority: p3
section: identity
topics:
    - identity
---

no consumer calls them, but they are the end of the lifecycle (retire a pool/application, move one between pools, suspend a membership) and have no replacement; removing them would remove capability, not a duplicate
