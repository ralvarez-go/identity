-- name: UpdateUser :exec
UPDATE users
   SET email         = sqlc.arg(email),
       name          = sqlc.arg(name),
       password_hash = sqlc.arg(password_hash),
       totp_secret   = sqlc.arg(totp_secret),
       totp_enabled  = sqlc.arg(totp_enabled),
       status        = sqlc.arg(status),
       pending_email = sqlc.arg(pending_email),
       must_change_password  = sqlc.arg(must_change_password),
       password_rechecked_at = sqlc.arg(password_rechecked_at),
       updated_at    = sqlc.arg(updated_at),
       deleted_at    = sqlc.arg(deleted_at),
       suspended_at     = sqlc.arg(suspended_at),
       suspended_until  = sqlc.arg(suspended_until),
       suspended_reason = sqlc.arg(suspended_reason),
       suspended_by     = sqlc.arg(suspended_by)
 WHERE id = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id);
