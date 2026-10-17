-- name: RevokeSessionInPool :one
-- Revokes one active session if its user belongs to the pool, returning the user.
UPDATE refresh_tokens rt
   SET revoked_at = now()
  FROM users u
 WHERE rt.id          = sqlc.arg(id)
   AND u.id           = rt.user_id
   AND u.pool_id      = sqlc.arg(pool_id)
   AND rt.revoked_at IS NULL
   AND rt.expires_at > now()
RETURNING rt.user_id;
