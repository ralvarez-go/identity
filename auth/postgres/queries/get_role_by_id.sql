-- name: GetRoleByID :one
SELECT id, code, name, description
  FROM roles
 WHERE id         = sqlc.arg(id)
   AND app_id      = sqlc.arg(app_id)
   AND deleted_at IS NULL;
