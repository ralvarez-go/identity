-- name: FindPATByHash :one
SELECT id, user_id, name, token_hash, token_prefix,
       expires_at, revoked_at, last_used_at, created_at
  FROM personal_access_tokens
 WHERE token_hash = sqlc.arg(token_hash)
   AND pool_id    = sqlc.arg(pool_id)::uuid;
