-- name: SetUserPasswordHash :execrows
UPDATE users
   SET password_hash = sqlc.arg(password_hash),
       updated_at    = sqlc.arg(updated_at)
 WHERE id         = sqlc.arg(id)
   AND deleted_at IS NULL;
