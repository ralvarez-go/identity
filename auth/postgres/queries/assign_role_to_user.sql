-- name: AssignRoleToUser :exec
INSERT INTO user_roles (user_id, role_id, granted_by)
VALUES (sqlc.arg(user_id), sqlc.arg(role_id), sqlc.arg(granted_by))
ON CONFLICT (user_id, role_id) DO NOTHING;
