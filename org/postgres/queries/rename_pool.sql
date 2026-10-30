-- name: RenamePool :execrows
UPDATE user_pools
   SET name = sqlc.arg(name), updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
