-- name: RevokeUserTrustedDevicesForApplication :exec
UPDATE trusted_devices t
   SET expires_at = now()
 WHERE t.user_id = sqlc.arg(user_id)
   AND t.pool_id = sqlc.arg(pool_id)::uuid
   AND t.expires_at > now()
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
