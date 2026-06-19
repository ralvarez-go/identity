-- name: ListPermissions :many
SELECT id, code, description
  FROM permissions
 ORDER BY code;