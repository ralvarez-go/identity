-- name: GetPermissionByCode :one
-- Permission codes are unique per application: the scoped one, or the default.
SELECT id, code, description
  FROM permissions
 WHERE code   = sqlc.arg(code)
   AND app_id = sqlc.arg(app_id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid;
