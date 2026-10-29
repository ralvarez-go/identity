-- name: ClearUserTOTP :execrows
UPDATE users
   SET totp_secret  = '',
       totp_enabled = FALSE,
       updated_at   = sqlc.arg(updated_at)
 WHERE id         = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND deleted_at IS NULL;
