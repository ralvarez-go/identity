-- name: RevokeAllRefreshTokens :exec
UPDATE refresh_tokens
   SET revoked_at = now()
 WHERE user_id    = sqlc.arg(user_id)
   AND revoked_at IS NULL;
