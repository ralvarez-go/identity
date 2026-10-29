-- name: RotateRefreshToken :execresult
-- Atomically revoke the old refresh token and insert the new one.
-- If the old token is already revoked (revoked_at IS NOT NULL) or is not
-- accepted at the application the call acts for, no INSERT occurs and
-- RowsAffected() returns 0 -> ErrTokenReuse. The new token's last_used_at is
-- stamped now: a rotation is the session's most recent activity. The pool comes
-- from the token's user; the shared bit from the pool policy narrowed by the
-- application.
WITH revoked AS (
    UPDATE refresh_tokens AS rt
       SET revoked_at = now()
     WHERE rt.hash        = sqlc.arg(old_hash)
       AND rt.pool_id     = sqlc.arg(pool_id)::uuid
       AND rt.revoked_at IS NULL
       AND EXISTS (
           SELECT 1
             FROM applications a
             JOIN user_pools p ON p.id = a.pool_id
            WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
              AND a.pool_id = rt.pool_id
              AND (rt.app_id = a.id OR (rt.shared AND p.session_scope = 'pool' AND NOT a.isolated)))
     RETURNING rt.id
)
INSERT INTO refresh_tokens (id, user_id, rotated_from_id, hash, user_agent, ip, created_at, expires_at,
                            last_used_at, session_started_at, pool_id, app_id, shared)
SELECT sqlc.arg(id), u.id, sqlc.arg(rotated_from_id), sqlc.arg(hash),
       sqlc.arg(user_agent), sqlc.arg(ip), sqlc.arg(created_at), sqlc.arg(expires_at), now(),
       sqlc.narg(session_started_at), u.pool_id,
       sqlc.arg(app_id)::uuid,
       COALESCE((SELECT up.session_scope = 'pool' AND NOT a.isolated
                   FROM applications a
                   JOIN user_pools up ON up.id = a.pool_id
                  WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
                    AND a.pool_id = u.pool_id), false)
  FROM users u
 WHERE u.id = sqlc.arg(user_id)
   AND u.pool_id = sqlc.arg(pool_id)::uuid
   AND EXISTS (SELECT 1 FROM revoked);
