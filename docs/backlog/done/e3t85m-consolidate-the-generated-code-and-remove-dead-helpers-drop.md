---
title: 'Consolidate the generated code and remove dead helpers'
priority: p3
section: identity
topics:
    - identity
---

drop the `ott_kind` override from the user sqlc config (so `user/postgres/db` no longer imports `auth` and the only archtest exception disappears) and remove `TOTPBackupCodeLength`, `scope.WithApplicationName` and `testhelper.GetConnection`

change: [remove deprecated APIs](../../changes/2026-10-28-remove-deprecated-apis.md)
