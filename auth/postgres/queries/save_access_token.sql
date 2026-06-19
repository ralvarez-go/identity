-- name: SaveAccessToken :exec
INSERT INTO access_tokens (id, user_id, hash, expires_at)
VALUES ($1, $2, $3, $4);