-- name: GetRoleByCode :one
SELECT id, code, name, description
  FROM roles
 WHERE code       = sqlc.arg(code)
   AND deleted_at IS NULL;
