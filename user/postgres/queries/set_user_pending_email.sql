-- name: SetUserPendingEmail :execrows
UPDATE users
   SET pending_email = sqlc.arg(pending_email),
       updated_at    = sqlc.arg(updated_at)
 WHERE id         = sqlc.arg(id)
   AND deleted_at IS NULL;
