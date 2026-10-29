-- name: RotateRefreshToken :execresult
-- Atomically revoke the old refresh token and insert the new one.
-- If the old token is already revoked (revoked_at IS NOT NULL),
-- no INSERT occurs and RowsAffected() returns 0 → ErrTokenReuse.
-- The new token's last_used_at is stamped now: a rotation is the session's
-- most recent activity. The pool comes from the token's user.
WITH revoked AS (
    UPDATE refresh_tokens AS rt
       SET revoked_at = now()
     WHERE rt.hash        = sqlc.arg(old_hash)
       AND rt.revoked_at IS NULL
     RETURNING rt.id
)
INSERT INTO refresh_tokens (id, user_id, rotated_from_id, hash, user_agent, ip, created_at, expires_at,
                            last_used_at, session_started_at, pool_id)
SELECT sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(rotated_from_id), sqlc.arg(hash),
       sqlc.arg(user_agent), sqlc.arg(ip), sqlc.arg(created_at), sqlc.arg(expires_at), now(),
       sqlc.narg(session_started_at), u.pool_id
  FROM users u
 WHERE u.id = sqlc.arg(user_id)
   AND EXISTS (SELECT 1 FROM revoked);
