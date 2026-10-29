-- name: RevokeSharedRefreshTokensByPool :exec
UPDATE refresh_tokens
   SET revoked_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND shared
   AND revoked_at IS NULL;
