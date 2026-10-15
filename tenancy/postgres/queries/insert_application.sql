-- name: InsertApplication :one
INSERT INTO applications (id, code, name, description, pool_id, require_membership, is_system)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name), sqlc.arg(description), sqlc.arg(pool_id),
        sqlc.arg(require_membership), sqlc.arg(is_system))
RETURNING id, code, name, description, pool_id, require_membership, is_system, created_at;
