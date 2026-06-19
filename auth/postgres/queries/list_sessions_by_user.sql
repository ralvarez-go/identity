-- name: ListSessionsByUser :many
SELECT id, user_agent, ip, created_at, created_at AS last_used_at
  FROM refresh_tokens
 WHERE user_id    = $1
   AND revoked_at IS NULL
   AND expires_at > now()
 ORDER BY created_at DESC;