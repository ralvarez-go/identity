-- name: ListPermissions :many
-- The scoped application's catalog, or the default application's.
SELECT id, code, description, app_id
  FROM permissions
 WHERE app_id = sqlc.arg(app_id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid
 ORDER BY code;
