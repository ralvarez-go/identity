-- name: GetPermissionsForUser :many
-- A user's permissions in one application: only roles of that application
-- grant anything, so authority never leaks across applications.
SELECT DISTINCT p.code
  FROM permissions p
  JOIN role_permissions rp ON rp.permission_id = p.id
  JOIN user_roles ur        ON ur.role_id = rp.role_id
  JOIN roles r              ON r.id = ur.role_id
 WHERE ur.user_id   = sqlc.arg(user_id)
   AND r.app_id     = sqlc.arg(app_id)::uuid
   AND r.pool_id    = sqlc.arg(pool_id)::uuid
   AND r.deleted_at IS NULL
 ORDER BY p.code;
