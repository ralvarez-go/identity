-- name: CreateRole :one
INSERT INTO roles (id, code, name, description, created_at, updated_at, app_id)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name), sqlc.arg(description), sqlc.arg(created_at), sqlc.arg(updated_at), sqlc.arg(app_id)::uuid)
RETURNING id, code, name, description;
