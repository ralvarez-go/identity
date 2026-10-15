-- name: GetPool :one
SELECT id, code, name, created_at
  FROM user_pools
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
