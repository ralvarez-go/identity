-- name: ConfirmUserPendingEmail :execrows
UPDATE users
   SET email         = pending_email,
       pending_email = NULL,
       updated_at    = sqlc.arg(updated_at)
 WHERE id            = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND pending_email IS NOT NULL
   AND deleted_at    IS NULL;
