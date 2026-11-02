---
title: 'Background breach re-check of a stored password'
priority: p2
section: identity
topics:
    - identity
---

`identity.WithPasswordRecheck` (opt-in) queues, off the request path and at most once per interval, the configured `WithPasswordPolicy` policies plus the identity rules against the password just verified; migration 030 adds `must_change_password` and `password_rechecked_at`, a hit marks the account and the next sign-in carries `auth.UserInfo.MustChangePassword` (`must_change_password` in the `identitygin` body), a new password clears it while a rehash of the same one does not, an infrastructure failure records nothing, the pool is bounded and `WaitPasswordRechecks` drains it; the mail queue moved to the shared `asyncQueue`

change: [password re-check](../../changes/2026-10-28-password-recheck.md)
