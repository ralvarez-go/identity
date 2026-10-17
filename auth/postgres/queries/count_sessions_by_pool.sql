-- name: CountSessionsByPool :one
SELECT count(*)::bigint
  FROM refresh_tokens rt
  JOIN users u ON u.id = rt.user_id
 WHERE u.pool_id     = sqlc.arg(pool_id)
   AND u.deleted_at IS NULL
   AND rt.revoked_at IS NULL
   AND rt.expires_at > now();
