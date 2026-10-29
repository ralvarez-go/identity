-- name: SaveRefreshToken :exec
INSERT INTO refresh_tokens (id, user_id, rotated_from_id, hash, user_agent, ip, created_at, expires_at,
                            session_started_at, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(rotated_from_id), sqlc.arg(hash),
        sqlc.arg(user_agent), sqlc.arg(ip), sqlc.arg(created_at), sqlc.arg(expires_at),
        sqlc.narg(session_started_at),
        (SELECT u.pool_id FROM users u WHERE u.id = sqlc.arg(user_id)));
