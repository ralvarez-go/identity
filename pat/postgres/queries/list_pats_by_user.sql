-- name: ListPATsByUser :many
SELECT id, user_id, name, token_hash, token_prefix,
       expires_at, revoked_at, last_used_at, created_at
  FROM personal_access_tokens
 WHERE user_id    = sqlc.arg(user_id)
   AND pool_id    = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL
 ORDER BY created_at DESC, id DESC;
