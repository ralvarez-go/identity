---
title: 'Give the database a role per schema'
priority: p3
section: identity
topics:
    - identity
---

today one application role holds grants on every identity table, so the codegen boundary is the only wall; a role per slice (its own credentials or `SET LOCAL ROLE` per transaction) with grants only to its schema would make the base refuse a cross-slice read even if a query slipped through. Decide the connection model first (pool per slice vs role per transaction)
