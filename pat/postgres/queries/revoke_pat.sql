-- name: RevokePAT :execrows
UPDATE personal_access_tokens
   SET revoked_at = now()
 WHERE id         = sqlc.arg(id)
   AND user_id    = sqlc.arg(user_id)
   AND pool_id    = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
