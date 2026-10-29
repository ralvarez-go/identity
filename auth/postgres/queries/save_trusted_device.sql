-- name: SaveTrustedDevice :exec
INSERT INTO trusted_devices (
    id, user_id, token_hash, user_agent, ip, created_at, expires_at, pool_id
) VALUES (
    sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(token_hash), sqlc.arg(user_agent),
    sqlc.arg(ip), sqlc.arg(created_at), sqlc.arg(expires_at),
    (SELECT u.pool_id FROM users u WHERE u.id = sqlc.arg(user_id))
);
