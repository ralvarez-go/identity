-- name: IsAccessTokenActive :one
-- The token must exist, be live and be accepted at the application the call
-- acts for: its own, or a shared one in a pool that still allows sharing and
-- whose application is not isolated. An empty application means "any
-- application of the pool" (single-pool callers that do not scope by app).
SELECT EXISTS (
    SELECT 1
      FROM access_tokens t
     WHERE t.id         = sqlc.arg(id)
       AND t.pool_id    = sqlc.arg(pool_id)::uuid
       AND t.revoked_at IS NULL
       AND t.expires_at > now()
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
       )
);
