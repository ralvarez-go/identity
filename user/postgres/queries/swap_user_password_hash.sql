-- name: SwapUserPasswordHash :execrows
UPDATE users
   SET password_hash = sqlc.arg(new_hash),
       updated_at    = sqlc.arg(updated_at)
 WHERE id            = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND password_hash = sqlc.arg(expected_hash)
   AND deleted_at    IS NULL;
