-- name: RevokeAllAccessTokensByPool :exec
-- A suspended pool loses every access token it issued, shared or not.
UPDATE access_tokens
   SET revoked_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
