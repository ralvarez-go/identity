-- name: CreatePermission :one
INSERT INTO permissions (id, code, description, app_id, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(description), sqlc.arg(app_id)::uuid,
        (SELECT a.pool_id FROM applications a WHERE a.id = sqlc.arg(app_id)::uuid))
RETURNING id, code, description;
