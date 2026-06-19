-- name: GetRoleByCode :one
SELECT id, code, name, description
  FROM roles
 WHERE code       = $1
   AND deleted_at IS NULL;