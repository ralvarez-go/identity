-- name: FindOTTByHash :one
SELECT t.id, t.user_id, t.kind, t.hash, t.expires_at, t.used_at, t.pool_id, t.app_id, t.shared
  FROM one_time_tokens t
 WHERE t.hash = sqlc.arg(hash)
   AND t.kind = sqlc.arg(kind)
   AND t.pool_id = sqlc.arg(pool_id)::uuid
   AND (
       sqlc.arg(app_id)::text = ''
       OR EXISTS (
       SELECT 1
         FROM applications a
         JOIN user_pools p ON p.id = a.pool_id
        WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
          AND a.pool_id = t.pool_id
          AND (t.app_id = a.id OR (t.shared AND p.session_scope = 'pool' AND NOT a.isolated))));
