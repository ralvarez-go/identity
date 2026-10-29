-- name: RevokeSharedAccessTokensByPool :exec
-- L0-8: a pool that stopped sharing (or an application that became isolated)
-- revokes every shared access token it issued, so switching the policy back
-- cannot bring an unexpired one to life.
UPDATE access_tokens
   SET revoked_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND shared
   AND revoked_at IS NULL;
