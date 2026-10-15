-- name: ListPermissionsForRole :many
SELECT p.id, p.code, p.description, p.app_id
  FROM permissions p
  JOIN role_permissions rp ON rp.permission_id = p.id
 WHERE rp.role_id = sqlc.arg(role_id)
 ORDER BY p.code;
