-- name: CreatePermission :one
INSERT INTO permissions (id, code, description, app_id)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(description), sqlc.arg(app_id)::uuid)
RETURNING id, code, description;
