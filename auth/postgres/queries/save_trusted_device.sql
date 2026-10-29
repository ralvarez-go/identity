-- name: SaveTrustedDevice :exec
INSERT INTO trusted_devices (
    id, user_id, token_hash, user_agent, ip, created_at, expires_at, pool_id, app_id, shared
)
SELECT sqlc.arg(id), u.id, sqlc.arg(token_hash), sqlc.arg(user_agent),
       sqlc.arg(ip), sqlc.arg(created_at), sqlc.arg(expires_at), u.pool_id,
       sqlc.arg(app_id)::uuid,
       COALESCE((SELECT up.session_scope = 'pool' AND NOT a.isolated
                   FROM applications a
                   JOIN user_pools up ON up.id = a.pool_id
                  WHERE a.id = sqlc.arg(app_id)::uuid
                    AND a.pool_id = u.pool_id), false)
  FROM users u
 WHERE u.id = sqlc.arg(user_id)
   AND u.pool_id = sqlc.arg(pool_id)::uuid;
