-- name: RevokeAllRefreshTokens :exec
UPDATE refresh_tokens
   SET revoked_at = now()
 WHERE user_id    = sqlc.arg(user_id)
   AND pool_id    = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
