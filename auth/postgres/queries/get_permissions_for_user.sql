-- name: GetPermissionsForUser :many
SELECT DISTINCT p.code
  FROM permissions p
  JOIN role_permissions rp ON rp.permission_id = p.id
  JOIN user_roles ur        ON ur.role_id = rp.role_id
  JOIN roles r              ON r.id = ur.role_id
 WHERE ur.user_id   = sqlc.arg(user_id)
   AND r.deleted_at IS NULL
 ORDER BY p.code;
