-- name: ListRolesForUser :many
SELECT r.id, r.code, r.name, r.description
  FROM roles r
  JOIN user_roles ur ON ur.role_id = r.id
 WHERE ur.user_id  = sqlc.arg(user_id)
   AND r.deleted_at IS NULL
 ORDER BY r.name;
