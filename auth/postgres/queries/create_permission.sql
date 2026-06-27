-- name: CreatePermission :one
INSERT INTO permissions (id, code, description)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(description))
RETURNING id, code, description;
