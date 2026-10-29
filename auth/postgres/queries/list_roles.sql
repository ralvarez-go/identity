-- name: ListRoles :many
SELECT id, code, name, description
  FROM roles
 WHERE deleted_at IS NULL
   AND app_id = sqlc.arg(app_id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid
 ORDER BY name;
