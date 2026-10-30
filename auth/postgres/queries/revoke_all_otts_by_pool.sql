-- name: RevokeAllOTTsByPool :exec
UPDATE one_time_tokens
   SET used_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND used_at IS NULL;
