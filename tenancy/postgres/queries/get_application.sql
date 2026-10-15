-- name: GetApplication :one
SELECT id, code, name, description, pool_id, require_membership, is_system, created_at
  FROM applications
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
