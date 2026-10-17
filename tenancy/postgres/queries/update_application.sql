-- name: UpdateApplication :execrows
-- The name and description of a live application; its code (the token audience) never changes.
UPDATE applications
   SET name = sqlc.arg(name), description = sqlc.arg(description), updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
