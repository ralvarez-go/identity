-- name: SaveRefreshToken :exec
INSERT INTO refresh_tokens (id, user_id, rotated_from_id, hash, user_agent, ip, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);