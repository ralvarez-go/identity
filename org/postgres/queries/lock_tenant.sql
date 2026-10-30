-- name: LockTenant :one
-- Serializes the use cases that must not race on a tenant's quota: two concurrent creations
-- cannot both pass the ceiling (ADR 0009).
SELECT id, code, name, admin_pool_id, default_pool_id, max_pools, max_applications, created_at
  FROM tenants
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL
   FOR UPDATE;
