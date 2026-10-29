-- name: SaveOTT :exec
INSERT INTO one_time_tokens (id, user_id, kind, hash, expires_at, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(kind), sqlc.arg(hash), sqlc.arg(expires_at),
        (SELECT u.pool_id FROM users u WHERE u.id = sqlc.arg(user_id)));
