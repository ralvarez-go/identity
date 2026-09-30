-- name: ListSessionsByUser :many
SELECT id, user_agent, ip, created_at, COALESCE(last_used_at, created_at)::timestamptz AS last_used_at
  FROM refresh_tokens
 WHERE user_id    = sqlc.arg(user_id)
   AND revoked_at IS NULL
   AND expires_at > now()
 ORDER BY created_at DESC;
