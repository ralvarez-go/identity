-- name: UpdateApplicationPolicy :execrows
UPDATE applications
   SET isolated = sqlc.arg(isolated), updated_at = now()
 WHERE id = sqlc.arg(id) AND pool_id = sqlc.arg(pool_id)::uuid AND deleted_at IS NULL;
