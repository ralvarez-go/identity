-- name: GetPool :one
SELECT id, code, name, created_at, suspended_at, suspended_reason, tenant_id
  FROM user_pools
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
