-- name: FindRefreshTokenByHash :one
-- rotated reports whether a successor token was issued from this one, which is
-- what separates a replayed (stolen) token from one revoked by logout.
-- A token is found only while it is accepted at the application the call acts
-- for: its own, or a shared one in a pool that still allows sharing and whose
-- application is not isolated.
SELECT rt.id, rt.user_id, rt.rotated_from_id, rt.hash, rt.user_agent, rt.ip,
       rt.created_at, rt.expires_at, rt.revoked_at,
       COALESCE(rt.session_started_at, rt.created_at)::timestamptz AS session_started_at,
       rt.pool_id, rt.app_id, rt.shared,
       EXISTS (SELECT 1 FROM refresh_tokens c WHERE c.rotated_from_id = rt.id) AS rotated
  FROM refresh_tokens rt
 WHERE rt.hash = sqlc.arg(hash)
   AND rt.pool_id = sqlc.arg(pool_id)::uuid
   AND (
       sqlc.arg(app_id)::text = ''
       OR EXISTS (
       SELECT 1
         FROM applications a
         JOIN user_pools p ON p.id = a.pool_id
        WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
          AND a.pool_id = rt.pool_id
          AND (rt.app_id = a.id OR (rt.shared AND p.session_scope = 'pool' AND NOT a.isolated))));
