-- name: ListTrustedDevices :many
SELECT t.id, t.user_id, t.token_hash, t.user_agent, t.ip, t.created_at, t.expires_at,
       t.last_used_at, t.pool_id, t.app_id, t.shared
  FROM trusted_devices t
 WHERE t.user_id = sqlc.arg(user_id)
   AND t.expires_at > now()
   AND t.pool_id = sqlc.arg(pool_id)::uuid
   AND (
       sqlc.arg(app_id)::text = ''
       OR EXISTS (
       SELECT 1
         FROM applications a
         JOIN user_pools p ON p.id = a.pool_id
        WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
          AND a.pool_id = t.pool_id
          AND (t.app_id = a.id OR (t.shared AND p.session_scope = 'pool' AND NOT a.isolated))))
 ORDER BY t.created_at DESC;
