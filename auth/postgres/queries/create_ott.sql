-- name: SaveOTT :exec
INSERT INTO one_time_tokens (id, user_id, kind, hash, expires_at)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(kind), sqlc.arg(hash), sqlc.arg(expires_at));
