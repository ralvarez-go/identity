-- name: RevokeSharedOTTsByPool :exec
UPDATE one_time_tokens
   SET used_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND shared
   AND used_at IS NULL;
