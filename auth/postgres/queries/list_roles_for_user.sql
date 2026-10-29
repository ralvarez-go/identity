-- name: ListRolesForUser :many
-- The roles a user holds in one application.
SELECT r.id, r.code, r.name, r.description
  FROM roles r
  JOIN user_roles ur ON ur.role_id = r.id
 WHERE ur.user_id  = sqlc.arg(user_id)
   AND r.app_id    = sqlc.arg(app_id)::uuid
   AND r.pool_id   = sqlc.arg(pool_id)::uuid
   AND r.deleted_at IS NULL
 ORDER BY r.name;
