-- name: RevokeUserAccessTokensForApplication :exec
-- The acceptance rule of ADR 0008: the application's own credentials and the
-- shared ones it still accepts (the pool allows sharing and it is not isolated).
UPDATE access_tokens t
   SET revoked_at = now()
 WHERE t.user_id = sqlc.arg(user_id)
   AND t.pool_id = sqlc.arg(pool_id)::uuid
   AND t.revoked_at IS NULL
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
