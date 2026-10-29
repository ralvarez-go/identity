-- name: MarkOTTUsed :execrows
UPDATE one_time_tokens
   SET used_at = now()
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND used_at IS NULL;
