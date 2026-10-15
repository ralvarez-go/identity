-- name: GetApplicationByCode :one
SELECT id, code, name, description, pool_id, require_membership, is_system, created_at
  FROM applications
 WHERE code = sqlc.arg(code) AND deleted_at IS NULL;
