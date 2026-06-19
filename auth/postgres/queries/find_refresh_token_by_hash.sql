-- name: FindRefreshTokenByHash :one
SELECT id, user_id, rotated_from_id, hash, user_agent, ip,
       created_at, expires_at, revoked_at
  FROM refresh_tokens
 WHERE hash = sqlc.arg(hash);
