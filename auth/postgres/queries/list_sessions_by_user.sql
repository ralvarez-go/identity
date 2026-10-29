-- name: ListSessionsByUser :many
SELECT rt.id, rt.user_agent, rt.ip, rt.created_at, COALESCE(rt.last_used_at, rt.created_at)::timestamptz AS last_used_at
  FROM refresh_tokens rt
 WHERE rt.user_id    = sqlc.arg(user_id)
   AND rt.pool_id    = sqlc.arg(pool_id)::uuid
   AND rt.revoked_at IS NULL
   AND rt.expires_at > now()
   AND (
       sqlc.arg(app_id)::text = ''
       OR EXISTS (
       SELECT 1
         FROM applications a
         JOIN user_pools p ON p.id = a.pool_id
        WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
          AND a.pool_id = rt.pool_id
          AND (rt.app_id = a.id OR (rt.shared AND p.session_scope = 'pool' AND NOT a.isolated))))
 ORDER BY rt.created_at DESC;
