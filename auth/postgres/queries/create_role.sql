-- name: CreateRole :one
INSERT INTO roles (id, code, name, description, created_at, updated_at)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name), sqlc.arg(description), sqlc.arg(created_at), sqlc.arg(updated_at))
RETURNING id, code, name, description;
