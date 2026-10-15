-- name: SaveUser :exec
INSERT INTO users (id, email, name, password_hash, status, created_at, updated_at, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(email), sqlc.arg(name), sqlc.arg(password_hash), sqlc.arg(status), sqlc.arg(created_at), sqlc.arg(updated_at), sqlc.arg(pool_id)::uuid);
