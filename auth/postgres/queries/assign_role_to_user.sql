-- name: AssignRoleToUser :exec
-- The pool comes from the role; the second composite foreign key keeps the user in
-- it, so a role can only be granted inside its own pool.
INSERT INTO user_roles (user_id, role_id, granted_by, pool_id)
SELECT sqlc.arg(user_id), sqlc.arg(role_id), sqlc.arg(granted_by), r.pool_id
  FROM roles r
 WHERE r.id = sqlc.arg(role_id)
   AND r.pool_id = sqlc.arg(pool_id)::uuid
ON CONFLICT (user_id, role_id) DO NOTHING;
