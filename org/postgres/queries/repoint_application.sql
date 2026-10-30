-- name: RepointApplication :execrows
UPDATE applications
   SET pool_id = sqlc.arg(pool_id), updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
