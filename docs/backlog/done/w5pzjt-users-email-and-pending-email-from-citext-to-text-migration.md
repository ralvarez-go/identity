---
title: '`users.email` and `pending_email` from `citext` to `text` (migration 032) with a lower-casing trigger (033)'
priority: p2
section: identity
---

the lookup by email under the policies went from 5.8 ms to 55 µs, no superuser needed. Three consumers that write or match addresses themselves are noted in the upgrade guide.

change: [email column as text](../../changes/2026-10-28-email-column-text.md)
