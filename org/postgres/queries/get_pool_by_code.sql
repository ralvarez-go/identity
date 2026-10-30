-- name: GetPoolByCode :one
SELECT id, code, name, created_at, suspended_at, suspended_reason, tenant_id
  FROM user_pools
 WHERE code = sqlc.arg(code) AND deleted_at IS NULL;
