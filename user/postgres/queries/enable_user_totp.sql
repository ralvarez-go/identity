-- name: EnableUserTOTP :execrows
UPDATE users
   SET totp_enabled = TRUE,
       updated_at   = sqlc.arg(updated_at)
 WHERE id           = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND totp_secret  <> ''
   AND deleted_at   IS NULL;
