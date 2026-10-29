-- name: GetApplication :one
SELECT id, code, name, description, pool_id, require_membership, is_system, created_at
  FROM applications
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL;
