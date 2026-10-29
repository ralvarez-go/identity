-- name: FindAccessTokenOwner :one
SELECT user_id
  FROM access_tokens
 WHERE id = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
