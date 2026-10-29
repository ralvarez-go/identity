-- name: SetUserTOTPSecret :execrows
UPDATE users
   SET totp_secret = sqlc.arg(totp_secret),
       updated_at  = sqlc.arg(updated_at)
 WHERE id           = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND totp_enabled = FALSE
   AND deleted_at   IS NULL;
