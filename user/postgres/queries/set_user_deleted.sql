-- name: SetUserDeleted :execrows
UPDATE users
   SET status        = sqlc.arg(deleted_status),
       email         = '',
       name          = '',
       password_hash = '',
       totp_secret   = '',
       totp_enabled  = false,
       pending_email = NULL,
       must_change_password  = false,
       password_rechecked_at = NULL,
       suspended_at     = NULL,
       suspended_until  = NULL,
       suspended_reason = NULL,
       suspended_by     = NULL,
       updated_at    = sqlc.arg(now),
       deleted_at    = sqlc.arg(now)
 WHERE id         = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND deleted_at IS NULL;
