-- name: GetPoolByCode :one
SELECT id, code, name, created_at
  FROM user_pools
 WHERE code = sqlc.arg(code) AND deleted_at IS NULL;
