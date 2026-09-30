-- name: MarkOTTUsed :execrows
UPDATE one_time_tokens
   SET used_at = now()
 WHERE id      = sqlc.arg(id)
   AND used_at IS NULL;
