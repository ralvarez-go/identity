-- name: InsertPool :one
INSERT INTO user_pools (id, code, name)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name))
RETURNING id, code, name, created_at, suspended_at, suspended_reason;
