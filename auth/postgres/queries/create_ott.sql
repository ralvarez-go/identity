-- name: SaveOTT :exec
INSERT INTO one_time_tokens (id, user_id, kind, hash, expires_at)
VALUES ($1, $2, $3, $4, $5);