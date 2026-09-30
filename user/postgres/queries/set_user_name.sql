-- name: SetUserName :execrows
UPDATE users
   SET name       = sqlc.arg(name),
       updated_at = sqlc.arg(updated_at)
 WHERE id         = sqlc.arg(id)
   AND deleted_at IS NULL;
