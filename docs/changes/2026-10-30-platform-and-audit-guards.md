---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, guides/privilege-model.md, changes/2026-10-30-tenant-ceiling-guard.md, changes/2026-10-30-tenant-quota-guard.md]
---

# Migration 051: the root flag, the audit trail and the suspension reason

## Why

Three columns or rows still trusted the caller:

- **`applications.is_root`** marks the seeded, protected root application, and the library refused to *delete* one
  (`ErrApplicationProtected`) — but `CreateApplication` took the flag from its caller and no trigger stopped a direct
  `UPDATE`. Any tenant could mark its own application root (and then delete it, since the delete check only looks at the
  flag), and a root application could sit in any tenant's pool, which contradicts the 048 backfill rule and the
  operator's model.
- **The audit trail** was append-only only if the deployment ran `roles.AuditAppendOnly`: the grants are opt-in, and a
  deployment that forgot them left the application role able to rewrite history.
- **`user_pools.suspended_reason`**: migration 045 ties the timestamp to the reason, but a reason of only whitespace
  passed; the service trims it, a direct write does not have to.

## What changed

- **`applications_root_guard`** (`BEFORE INSERT OR UPDATE` on `applications`): changing `is_root` in either direction
  needs a superuser or a `BYPASSRLS` role (`42501`); marking one additionally needs the pool to belong to the root
  tenant (`IDR01`). Rewriting the same value is always allowed. The store answers `ErrPlatformRoleRequired` for the
  first and the new `ErrRootApplicationPool` for the second, on `CreateApplication` and `RepointApplication`.
- **`audit_events_append_only_guard`**: one `BEFORE UPDATE OR DELETE OR TRUNCATE … FOR EACH STATEMENT` trigger
  refuses the statement to every role except a superuser or a `BYPASSRLS` one. A statement trigger, not a row one, so
  the role check runs once per statement: a prune of a million rows pays it once. The grants of
  `roles.AuditAppendOnly` stay as the second layer; the trigger is always on.
- **`user_pools_suspension_reason_not_blank`**: a `CHECK` that the reason is `NULL` or not blank. Migration 045's
  equality stays.
- The conformance row for the protected application and `TestDefaultApplicationIsNotProtectedButSystemOnesAre` now
  create their root application in a pool of the root tenant, which is where it may live.

## Impact and migration

No data migration. A deployment that creates a root application outside the root tenant, or marks one from the
application role, now fails; `EnsureRoot` (step f) is the only legitimate producer. A job that updates or deletes
`audit_events` must run on the platform role — which the [row-level security guide](../guides/row-level-security.md)
already required for pruning. A suspension reason of only spaces is refused.

## Verified

| Claim | Command |
|---|---|
| The flag needs the platform and the root tenant, and the store maps both sentinels | `go test ./org/postgres/ -run 'TestApplications_'` |
| The trail refuses `UPDATE`, `DELETE` and `TRUNCATE` to the application role and allows the platform | `go test ./org/postgres/ -run TestAudit_theTrailIsAppendOnly` |
| A blank suspension reason is refused and a real one accepted | `go test ./org/postgres/ -run TestPools_aSuspensionCarriesItsReason` |
| The migration creates the triggers and the constraint and the rollback removes them | `go test ./migrate/ -run TestPlatformAndAuditGuardsMigration` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
