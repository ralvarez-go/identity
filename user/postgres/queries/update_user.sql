-- name: UpdateUser :exec
UPDATE users
   SET email         = sqlc.arg(email),
       name          = sqlc.arg(name),
       password_hash = sqlc.arg(password_hash),
       totp_secret   = sqlc.arg(totp_secret),
       totp_enabled  = sqlc.arg(totp_enabled),
       status        = sqlc.arg(status),
       pending_email = sqlc.arg(pending_email),
       updated_at    = sqlc.arg(updated_at),
       deleted_at    = sqlc.arg(deleted_at)
 WHERE id = sqlc.arg(id);
