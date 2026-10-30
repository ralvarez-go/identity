-- name: RevokeAllRefreshTokensByPool :exec
UPDATE refresh_tokens
   SET revoked_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
