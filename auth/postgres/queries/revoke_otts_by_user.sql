-- name: RevokeOTTsByUser :exec
UPDATE one_time_tokens
   SET used_at = now()
 WHERE user_id = sqlc.arg(user_id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND kind    = sqlc.arg(kind)
   AND used_at IS NULL;
