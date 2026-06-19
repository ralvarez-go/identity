-- name: GetRoleByID :one
SELECT id, code, name, description
  FROM roles
 WHERE id         = $1
   AND deleted_at IS NULL;