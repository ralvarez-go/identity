-- name: SetUserDeleted :execrows
UPDATE users
   SET status        = 'deleted',
       email         = '',
       name          = '',
       password_hash = '',
       totp_secret   = '',
       totp_enabled  = false,
       pending_email = NULL,
       updated_at    = sqlc.arg(now),
       deleted_at    = sqlc.arg(now)
 WHERE id         = sqlc.arg(id)
   AND deleted_at IS NULL;
