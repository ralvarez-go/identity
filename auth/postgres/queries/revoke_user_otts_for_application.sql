-- name: RevokeUserOTTsForApplication :exec
UPDATE one_time_tokens t
   SET used_at = now()
 WHERE t.user_id = sqlc.arg(user_id)
   AND t.pool_id = sqlc.arg(pool_id)::uuid
   AND t.used_at IS NULL
   AND (
       t.app_id = sqlc.arg(app_id)::uuid
       OR (t.shared AND EXISTS (
           SELECT 1
             FROM applications a
             JOIN user_pools up ON up.id = a.pool_id
            WHERE a.id = sqlc.arg(app_id)::uuid
              AND a.pool_id = t.pool_id
              AND up.session_scope = 'pool'
              AND NOT a.isolated)));
