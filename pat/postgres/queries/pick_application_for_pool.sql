-- name: PickApplicationForPool :one
-- The oldest live application of a pool, used when the caller named none.
SELECT id
  FROM applications
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL
 ORDER BY created_at, id
 LIMIT 1;
