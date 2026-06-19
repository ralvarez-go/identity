-- name: ListRoles :many
SELECT id, code, name, description
  FROM roles
 WHERE deleted_at IS NULL
 ORDER BY name;