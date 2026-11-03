-- name: ListPATsByUser :many
SELECT t.id, t.user_id, t.name, t.token_hash, t.token_prefix,
       t.expires_at, t.revoked_at, t.last_used_at, t.created_at, t.pool_id, t.app_id, t.shared, t.permissions, t.rate_limit_per_minute
  FROM personal_access_tokens t
 WHERE t.user_id    = sqlc.arg(user_id)
   AND t.pool_id    = sqlc.arg(pool_id)::uuid
   AND t.revoked_at IS NULL
   AND (
       sqlc.arg(app_id)::text = ''
       OR EXISTS (
       SELECT 1
         FROM applications a
         JOIN user_pools p ON p.id = a.pool_id
        WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
          AND a.pool_id = t.pool_id
          AND (t.app_id = a.id OR (t.shared AND p.session_scope = 'pool' AND NOT a.isolated))))
 ORDER BY t.created_at DESC, t.id DESC;
