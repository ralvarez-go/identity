-- name: PickApplicationForUser :one
-- The application a token falls back to when the caller named none: the oldest
-- live application of the user's pool. Production code always names one; this
-- keeps single-pool callers and fixtures working while the composite foreign key
-- still proves the application belongs to the pool.
SELECT a.id
  FROM applications a
  JOIN users u ON u.pool_id = a.pool_id
 WHERE u.id = sqlc.arg(user_id)
   AND a.deleted_at IS NULL
 ORDER BY a.created_at, a.id
 LIMIT 1;
