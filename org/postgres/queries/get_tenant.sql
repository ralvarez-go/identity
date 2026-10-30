-- name: GetTenant :one
-- The tenant row the pool belongs to (ADR 0009). A tenant names two pools; both are NULL only
-- while the transaction that creates the tenant runs.
SELECT id, code, name, admin_pool_id, default_pool_id, max_pools, max_applications, created_at
  FROM tenants
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
