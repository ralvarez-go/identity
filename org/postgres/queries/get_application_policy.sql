-- name: GetApplicationPolicy :one
SELECT isolated
  FROM applications
 WHERE id = sqlc.arg(id) AND pool_id = sqlc.arg(pool_id)::uuid AND deleted_at IS NULL;
