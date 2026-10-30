-- name: ListPoolsByTenant :many
-- Every live pool of one tenant, for a tenant-wide suspension. Keyset page ordered by id so a
-- tenant with many pools is walked without loading them all.
SELECT id, code, name, created_at, suspended_at, suspended_reason, tenant_id
  FROM user_pools
 WHERE tenant_id = sqlc.arg(tenant_id)::uuid
   AND deleted_at IS NULL
   AND (sqlc.arg(after_id)::text = '' OR id > sqlc.arg(after_id)::uuid)
 ORDER BY id
 LIMIT sqlc.arg(page_limit);
