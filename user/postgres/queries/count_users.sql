-- name: CountUsers :one
SELECT COUNT(*)
  FROM users
 WHERE deleted_at IS NULL
   AND pool_id = sqlc.arg(pool_id)::uuid;
