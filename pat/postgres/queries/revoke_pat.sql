-- name: RevokePAT :execrows
UPDATE personal_access_tokens t
   SET revoked_at = now()
 WHERE t.id         = sqlc.arg(id)
   AND t.user_id    = sqlc.arg(user_id)
   AND t.pool_id    = sqlc.arg(pool_id)::uuid
   AND t.revoked_at IS NULL
   AND (
       sqlc.arg(app_id)::text = ''
       OR EXISTS (
       SELECT 1
         FROM applications a
         JOIN user_pools p ON p.id = a.pool_id
        WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
          AND a.pool_id = t.pool_id
          AND (t.app_id = a.id OR (t.shared AND p.session_scope = 'pool' AND NOT a.isolated))));
