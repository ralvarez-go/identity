-- name: SetRolePermission :exec
INSERT INTO role_permissions (role_id, permission_id)
VALUES (sqlc.arg(role_id), sqlc.arg(permission_id))
ON CONFLICT (role_id, permission_id) DO NOTHING;
