-- name: ListSessionsByPool :many
-- Active sessions of every user in a pool, newest id first. The cursor is the last id of the
-- previous page; refresh-token ids are UUIDv7, so id order is creation order.
SELECT rt.id, rt.user_id, u.email::text AS email, rt.user_agent, rt.ip, rt.created_at,
       COALESCE(rt.last_used_at, rt.created_at)::timestamptz AS last_used_at
  FROM refresh_tokens rt
  JOIN users u ON u.id = rt.user_id
 WHERE u.pool_id     = sqlc.arg(pool_id)
   AND u.deleted_at IS NULL
   AND rt.revoked_at IS NULL
   AND rt.expires_at > now()
   AND (sqlc.arg(after_id)::text = '' OR rt.id < NULLIF(sqlc.arg(after_id)::text, '')::uuid)
 ORDER BY rt.id DESC
 LIMIT sqlc.arg(page_limit);
