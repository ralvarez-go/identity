-- name: ListPermissionsForRole :many
SELECT p.id, p.code, p.description
  FROM permissions p
  JOIN role_permissions rp ON rp.permission_id = p.id
 WHERE rp.role_id = $1
 ORDER BY p.code;