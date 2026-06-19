-- name: RemoveRoleFromUser :exec
DELETE FROM user_roles
 WHERE user_id = sqlc.arg(user_id)
   AND role_id = sqlc.arg(role_id);
