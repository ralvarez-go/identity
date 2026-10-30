-- name: GetTenantByCode :one
SELECT id, code, name, admin_pool_id, default_pool_id, max_pools, max_applications, created_at
  FROM tenants
 WHERE code = sqlc.arg(code) AND deleted_at IS NULL;
