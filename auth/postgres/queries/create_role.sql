-- name: CreateRole :one
-- The pool comes from the application the role belongs to, pinned by a composite
-- foreign key.
INSERT INTO roles (id, code, name, description, created_at, updated_at, app_id, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name), sqlc.arg(description), sqlc.arg(created_at),
        sqlc.arg(updated_at), sqlc.arg(app_id)::uuid,
        (SELECT a.pool_id FROM applications a
          WHERE a.id = sqlc.arg(app_id)::uuid AND a.pool_id = sqlc.arg(pool_id)::uuid))
RETURNING id, code, name, description;
