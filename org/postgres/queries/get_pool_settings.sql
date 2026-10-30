-- name: GetPoolSettings :one
SELECT session_scope, pat_scope_max, allow_shared
  FROM user_pools
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
