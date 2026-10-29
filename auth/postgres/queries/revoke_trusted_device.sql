-- name: RevokeTrustedDevice :execrows
DELETE FROM trusted_devices t
 WHERE t.id      = sqlc.arg(id)
   AND t.user_id = sqlc.arg(user_id)
   AND t.pool_id = sqlc.arg(pool_id)::uuid
   AND (
       sqlc.arg(app_id)::text = ''
       OR EXISTS (
           SELECT 1
             FROM applications a
             JOIN user_pools p ON p.id = a.pool_id
            WHERE a.id = sqlc.arg(app_id)::uuid
              AND a.pool_id = t.pool_id
              AND (t.app_id = a.id OR (t.shared AND p.session_scope = 'pool' AND NOT a.isolated))
       )
   );
