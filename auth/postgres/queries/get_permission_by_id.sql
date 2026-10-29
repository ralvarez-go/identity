-- name: GetPermissionByID :one
SELECT id, code, description
  FROM permissions
 WHERE id      = sqlc.arg(id)
   AND app_id  = sqlc.arg(app_id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid;
