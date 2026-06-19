-- name: FindOTTByHash :one
SELECT id, user_id, kind, hash, expires_at, used_at
  FROM one_time_tokens
 WHERE hash = $1
   AND kind = $2;