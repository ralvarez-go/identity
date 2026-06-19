-- name: UpdateUser :exec
UPDATE users
   SET email         = $2,
       name          = $3,
       password_hash = $4,
       totp_secret   = $5,
       totp_enabled  = $6,
       status        = $7,
       pending_email = $8,
       updated_at    = $9,
       deleted_at    = $10
 WHERE id = $1;