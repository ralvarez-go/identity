-- name: SetRolePermission :exec
-- The pool comes from the role, and the second composite foreign key keeps the
-- permission in the same one: a pair across applications cannot be created.
INSERT INTO role_permissions (role_id, permission_id, pool_id)
SELECT sqlc.arg(role_id), sqlc.arg(permission_id), r.pool_id
  FROM roles r
 WHERE r.id = sqlc.arg(role_id)
   AND r.pool_id = sqlc.arg(pool_id)::uuid
   AND EXISTS (
       SELECT 1 FROM permissions p
        WHERE p.id = sqlc.arg(permission_id)
          AND p.pool_id = sqlc.arg(pool_id)::uuid)
ON CONFLICT (role_id, permission_id) DO NOTHING;
