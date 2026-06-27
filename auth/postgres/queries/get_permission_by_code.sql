-- name: GetPermissionByCode :one
SELECT id, code, description
  FROM permissions
 WHERE code = sqlc.arg(code);
