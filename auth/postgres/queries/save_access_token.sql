-- name: SaveAccessToken :exec
-- The pool comes from the token's user; the application is the one the call
-- acts for, and the shared bit is the pool's policy narrowed by the
-- application's isolated flag. The composite foreign key proves the application
-- belongs to the pool.
INSERT INTO access_tokens (id, user_id, hash, expires_at, pool_id, app_id, shared)
SELECT sqlc.arg(id), u.id, sqlc.arg(hash), sqlc.arg(expires_at), u.pool_id,
       sqlc.arg(app_id)::uuid,
       COALESCE((SELECT up.session_scope = 'pool' AND NOT a.isolated
                   FROM applications a
                   JOIN user_pools up ON up.id = a.pool_id
                  WHERE a.id = sqlc.arg(app_id)::uuid
                    AND a.pool_id = u.pool_id), false)
  FROM users u
 WHERE u.id = sqlc.arg(user_id)
   AND u.pool_id = sqlc.arg(pool_id)::uuid;
