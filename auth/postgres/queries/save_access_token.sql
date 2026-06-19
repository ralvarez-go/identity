-- name: SaveAccessToken :exec
INSERT INTO access_tokens (id, user_id, hash, expires_at)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(hash), sqlc.arg(expires_at));
