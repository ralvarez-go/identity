-- name: RemoveRolePermission :exec
DELETE FROM role_permissions
 WHERE role_id       = sqlc.arg(role_id)
   AND permission_id = sqlc.arg(permission_id)
   AND pool_id       = sqlc.arg(pool_id)::uuid;
