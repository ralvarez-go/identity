-- name: FindRefreshTokenByHash :one
-- rotated reports whether a successor token was issued from this one, which is
-- what separates a replayed (stolen) token from one revoked by logout.
SELECT rt.id, rt.user_id, rt.rotated_from_id, rt.hash, rt.user_agent, rt.ip,
       rt.created_at, rt.expires_at, rt.revoked_at,
       COALESCE(rt.session_started_at, rt.created_at)::timestamptz AS session_started_at,
       EXISTS (SELECT 1 FROM refresh_tokens c WHERE c.rotated_from_id = rt.id) AS rotated
  FROM refresh_tokens rt
 WHERE rt.hash = sqlc.arg(hash);
