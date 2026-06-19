-- name: CreateRole :one
INSERT INTO roles (id, code, name, description, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, code, name, description;