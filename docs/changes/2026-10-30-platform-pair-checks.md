---
status: done
project: identity
date: 2026-10-30
related: [guides/privilege-model.md, guides/row-level-security.md, changes/2026-10-29-deploy-gates.md, changes/2026-10-29-rls-platform-role-and-cost.md]
---

# The platform credential is checked too: three new `validate` gates

## Why

`identity validate --multi-pool` checked one half of the credential pair: the application role (not the owner, not a
superuser or `BYPASSRLS`, able to read). The platform role was never read, so the two quiet failures the
[row-level security guide](../guides/row-level-security.md) warns about went undetected: a platform DSN whose role does
not bypass — a retention job that deletes nothing and reports zero — and an application role that is a member of the
platform one, which leaves the isolation one `SET ROLE` away.

## What changed

- **`platform-role`**: the role of the platform DSN must be a superuser or have `BYPASSRLS`. A role that is subject to
  the policies is a failure, not a warning.
- **`platform-separation`**: the two `current_user` names must differ and `pg_has_role(app_role, platform_role, 'USAGE')`
  must be false. The same DSN twice fails both checks (it does not bypass either).
- **`platform-privilege`**: the platform role must be able to `SELECT` from `tenants`, `user_pools` and `audit_events`
  and `DELETE` from `audit_events`. `BYPASSRLS` skips the policies, not the grants, so a role with the attribute and no
  grants is still a no-op.
- `TableState` gains `CanDelete` (`has_table_privilege(..., 'DELETE')`), `Catalog` gains `IsMember` (`pg_has_role`), and
  `deploycheck.MultiPoolDeps` gains `Platform` and `PlatformErr`.
- **`identity validate --multi-pool --platform-dsn`**: the command opens the second DSN and passes its catalog. Without
  `--platform-dsn` the three lines are **skipped**, so an existing single-credential run keeps working; a DSN that is
  given but unreachable fails `platform-role`.

## Impact and migration

No migration. A deployment that already passes `--platform-dsn` for `--mapping` gets the three checks for free; one
whose platform role is wrong (or is the application role) now fails the gate, which is the point. The report grows by
three lines.

## Verified

| Claim | Command |
|---|---|
| The three checks pass with a `BYPASSRLS` platform role and fail with a plain one, the same role or a member | `go test ./internal/deploycheck/ -run 'TestMultiPool_.*Platform'` |
| The real catalog agrees, including `pg_has_role` | `go test ./internal/deploycheck/ -run TestPGCatalog_thePlatformPair` |
| The command reports the three lines and fails the two misconfigurations | `go test ./internal/cli/ -run TestValidate_deployGatesAgainstADatabase` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
