-- name: GetRoleByID :one
SELECT id, code, name, description
  FROM roles
 WHERE id         = sqlc.arg(id)
   AND deleted_at IS NULL;
